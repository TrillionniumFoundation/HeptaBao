"""HIA descriptors and registry versus the verbatim original Rust business code.

The appended adapter admits bounded byte snapshots and serializes all seven
actual getters. Every constructor, replacement and registry operation is the
original Rust method. The sdk_paths source is copied only because lib.rs names
its module; SDK path methods are not migrated or exercised by these tests.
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
from hia.tests.test_plugin_contracts import (ROOT, SOURCES, EXPORTS, MAX_U64, SENTINEL, DIGEST,
    descriptor, descriptor_request, registry_request, packed, store_wire, unpack_store, decode)
from hia.tools.native import NativeModule

CORPUS_CASES = {'descriptors': 2048, 'registry': 2048, 'trace_steps': 2048, 'wire_admission': 1024}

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
    // Preserve byte lengths, boundaries and separators for the original
    // domain parsers, whose successful inputs are all ASCII.
    input.iter().map(|v| if v.is_ascii() { *v as char } else { '\0' }).collect()
}
fn oracle_id(input: &[u8]) -> Result<Id, u32> {
    Id::parse(oracle_ascii_probe(input)).map_err(|error| 4096 | (error as u32 + 1))
}
fn oracle_path(input: &[u8]) -> Result<CanonicalPath, u32> {
    CanonicalPath::parse(oracle_ascii_probe(input)).map_err(|error| 4096 | (error as u32 + 1))
}
fn oracle_kind(value: u8) -> Option<PluginKind> {
    Some(match value { 0 => PluginKind::Secrets, 1 => PluginKind::Authentication,
        2 => PluginKind::Database, 3 => PluginKind::Kms, 4 => PluginKind::Audit, _ => return None })
}
fn oracle_status(value: u8) -> Option<PluginStatus> {
    Some(match value { 0 => PluginStatus::Registered, 1 => PluginStatus::Enabled,
        2 => PluginStatus::Disabled, 3 => PluginStatus::Revoked, _ => return None })
}
fn oracle_id_field(input: &[u8], start: usize, length: usize, required: bool) -> Result<Option<Id>, u32> {
    if length > 64 || !oracle_zero(&input[start+length..start+64]) { return Err(7); }
    if required { oracle_id(&input[start..start+length]).map(Some) }
    else if length == 0 { Ok(None) } else { Err(7) }
}
fn oracle_path_field(input: &[u8], start: usize, length: usize) -> Result<CanonicalPath, u32> {
    if length > 1024 || !oracle_zero(&input[start+length..start+1024]) { return Err(7); }
    oracle_path(&input[start..start+length])
}
fn oracle_parse_record(header: &[u8], id: &[u8], command: &[u8]) -> Option<PluginDescriptor> {
    if header.len() != 48 || header[0] as usize != id.len() || oracle_u16(header, 4) != command.len()
        || id.len() > 64 || command.len() > 1024 || header[3] != 0
        || oracle_u16(header, 6) == 0 || oracle_u64(header, 8) == 0 || oracle_zero(&header[16..48]) {
        return None;
    }
    Some(PluginDescriptor { id: oracle_id(id).ok()?, kind: oracle_kind(header[1])?,
        command: oracle_path(command).ok()?, checksum: header[16..48].try_into().ok()?,
        protocol_version: oracle_u16(header, 6) as u16, status: oracle_status(header[2])?,
        generation: oracle_u64(header, 8) })
}
fn oracle_fixed(input: &[u8]) -> Option<PluginDescriptor> {
    if input.len() != 1136 { return None; }
    let il = input[0] as usize;
    let cl = oracle_u16(input, 4);
    if il > 64 || cl > 1024 || !oracle_zero(&input[48+il..112])
        || !oracle_zero(&input[112+cl..]) { return None; }
    oracle_parse_record(&input[..48], &input[48..48+il], &input[112..112+cl])
}
fn oracle_header(value: &PluginDescriptor) -> Vec<u8> {
    // These seven accessors are the original methods, not duplicate fields.
    let id = value.id().as_str().as_bytes();
    let command = value.command().as_str().as_bytes();
    let mut out = vec![id.len() as u8, value.kind() as u8, value.status() as u8, 0];
    out.extend_from_slice(&(command.len() as u16).to_le_bytes());
    out.extend_from_slice(&value.protocol_version().to_le_bytes());
    out.extend_from_slice(&value.generation().to_le_bytes());
    out.extend_from_slice(value.checksum());
    out
}
fn oracle_wire(value: &PluginDescriptor) -> Vec<u8> {
    let mut out = oracle_header(value);
    out.resize(1136, 0);
    let id = value.id().as_str().as_bytes();
    let command = value.command().as_str().as_bytes();
    out[48..48+id.len()].copy_from_slice(id);
    out[112..112+command.len()].copy_from_slice(command);
    out
}
fn oracle_descriptor_request(q: &[u8]) -> Result<(u8, Option<Id>, PluginKind, CanonicalPath, [u8;32], u16), u32> {
    if q.len() != 1136 || !(1..=2).contains(&q[3]) || q[2] != 0 || q[1] > 4
        || (q[3] == 2 && q[1] != 0) || !oracle_zero(&q[8..16]) { return Err(7); }
    let id = oracle_id_field(q, 48, q[0] as usize, q[3] == 1)?;
    let command = oracle_path_field(q, 112, oracle_u16(q, 4))?;
    Ok((q[3], id, oracle_kind(q[1]).unwrap(), command, q[16..48].try_into().unwrap(), oracle_u16(q, 6) as u16))
}
pub fn oracle_descriptor(q: &[u8], source: &[u8], old_output: &[u8]) -> (u32, Vec<u8>, Vec<u8>) {
    let reject = |code| (code, source.to_vec(), old_output.to_vec());
    if old_output.len() != 1136 { return reject(7); }
    let (op, id, kind, command, checksum, protocol) = match oracle_descriptor_request(q) {
        Ok(value) => value, Err(code) => return reject(code),
    };
    let result = if op == 1 {
        if !source.is_empty() { return reject(7); }
        PluginDescriptor::new(id.unwrap(), kind, command, checksum, protocol)
    } else {
        let Some(original) = oracle_fixed(source) else { return reject(7); };
        original.replacement(command, checksum, protocol)
    };
    match result {
        Ok(value) => (0, source.to_vec(), oracle_wire(&value)),
        Err(error) => reject(error as u32 + 1),
    }
}
fn oracle_registry_request(q: &[u8]) -> Result<(u8, Option<Id>, Option<PluginDescriptor>), u32> {
    if q.len() != 1216 || !(1..=6).contains(&q[0]) || !oracle_zero(&q[2..16]) { return Err(7); }
    let id = oracle_id_field(q, 16, q[1] as usize, q[0] != 1)?;
    let candidate = if q[0] == 1 || q[0] == 6 { Some(oracle_fixed(&q[80..]).ok_or(7u32)?) }
                    else if oracle_zero(&q[80..]) { None } else { return Err(7); };
    Ok((q[0], id, candidate))
}
fn oracle_restore(before: &[u8]) -> Option<(PluginRegistry, usize)> {
    if before.len() < 16 || &before[..4] != b"HPC1" { return None; }
    let capacity = oracle_u32(before, 4);
    let used = oracle_u32(before, 8);
    let count = oracle_u32(before, 12);
    if capacity > 1048560 || before.len() != 16+capacity || used > capacity || count > 512
        || !oracle_zero(&before[16+used..]) { return None; }
    let data = &before[16..16+used];
    let mut registry = PluginRegistry::default();
    let mut previous: Option<Id> = None;
    let mut pos = 0;
    for _ in 0..count {
        let header = data.get(pos..pos+48)?;
        let il = header[0] as usize;
        let cl = oracle_u16(header, 4);
        pos += 48;
        let id = data.get(pos..pos+il)?;
        pos += il;
        let command = data.get(pos..pos+cl)?;
        pos += cl;
        let value = oracle_parse_record(header, id, command)?;
        if previous.as_ref().is_some_and(|old| old >= value.id()) { return None; }
        previous = Some(value.id().clone());
        registry.plugins.insert(value.id().clone(), value);
    }
    (pos == data.len()).then_some((registry, capacity))
}
fn oracle_body(registry: &PluginRegistry) -> Vec<u8> {
    let mut out = Vec::new();
    for (id, value) in &registry.plugins {
        assert_eq!(id, value.id());
        out.extend_from_slice(&oracle_header(value));
        out.extend_from_slice(value.id().as_str().as_bytes());
        out.extend_from_slice(value.command().as_str().as_bytes());
    }
    out
}
fn oracle_store(body: &[u8], capacity: usize, count: usize) -> Vec<u8> {
    let mut out = b"HPC1".to_vec();
    for value in [capacity, body.len(), count] { out.extend_from_slice(&(value as u32).to_le_bytes()); }
    out.extend_from_slice(body);
    out.resize(16+capacity, 0);
    out
}
pub fn oracle_registry(q: &[u8], before: &[u8], old_output: &[u8]) -> (u32, Vec<u8>, Vec<u8>) {
    let reject = |code| (code, before.to_vec(), old_output.to_vec());
    if old_output.len() != 1136 { return reject(7); }
    let (op, id, candidate) = match oracle_registry_request(q) {
        Ok(value) => value, Err(code) => return reject(code),
    };
    let Some((mut registry, capacity)) = oracle_restore(before) else { return reject(7); };
    let result = match op {
        1 => registry.register(candidate.unwrap()).map(|_| None),
        2 => registry.get(id.as_ref().unwrap()).map(|value| Some(value.clone())),
        3 => registry.enable(id.as_ref().unwrap()).map(|_| None),
        4 => registry.disable(id.as_ref().unwrap()).map(|_| None),
        5 => registry.revoke(id.as_ref().unwrap()).map(|_| None),
        6 => registry.upgrade(id.as_ref().unwrap(), candidate.unwrap()).map(|_| None),
        _ => unreachable!(),
    };
    let view = match result { Ok(value) => value, Err(error) => return reject(error as u32 + 1) };
    let body = oracle_body(&registry);
    if body.len() > capacity || registry.plugins.len() > 512 { return reject(8); }
    let output = view.as_ref().map(oracle_wire).unwrap_or_else(|| vec![0;1136]);
    (0, oracle_store(&body, capacity, registry.plugins.len()), output)
}
'''

MAIN = r'''
#![forbid(unsafe_code)]
extern crate self as heptabao_domain;
mod domain;
mod plugin;
pub use domain::{CanonicalPath, DomainError, Id};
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
        let (status, after, response) = match fields[0] {
            "plugin_descriptor" => plugin::oracle_descriptor(&unhex(fields[1]), &unhex(fields[2]), &unhex(fields[3])),
            "plugin_registry" => plugin::oracle_registry(&unhex(fields[1]), &unhex(fields[2]), &unhex(fields[3])),
            _ => panic!("unknown oracle command"),
        };
        writeln!(output, "{status}\t{}\t{}", hex(&after), hex(&response))?;
    }
    output.flush()
}
'''


class PluginContractsRustOracle(RustOracle):
    def __init__(self, rustc=None):
        selected = rustc or os.environ.get('HEPTABAO_RUSTC') or shutil.which('rustc')
        if selected is None:
            raise RuntimeError('Set HEPTABAO_RUSTC; original Rust execution is required')
        self.rustc = Path(selected).resolve()
        self._temporary = tempfile.TemporaryDirectory(prefix='heptabao-plugin-contracts-oracle-')
        work = Path(self._temporary.name)
        try:
            domain = (ROOT / 'crates/heptabao-domain/src/lib.rs').read_bytes()
            plugin = (ROOT / 'crates/heptabao-plugin-contracts/src/lib.rs').read_bytes()
            sdk_paths = (ROOT / 'crates/heptabao-plugin-contracts/src/sdk_paths.rs').read_bytes()
            excerpt = domain[domain.index(b'pub const MAX_ID_BYTES'):
                             domain.index(b'#[derive(Clone, Eq, PartialEq)]\npub struct SecretValue')]
            (work / 'domain.rs').write_bytes(b'use std::error::Error;\nuse std::fmt;\n' + excerpt)
            (work / 'plugin.rs').write_bytes(plugin + ADAPTER.encode())
            (work / 'plugin').mkdir()
            (work / 'plugin/sdk_paths.rs').write_bytes(sdk_paths)
            (work / 'main.rs').write_text(MAIN)
            self.executable = work / 'oracle'
            version = subprocess.run([str(self.rustc), '--version'], capture_output=True,
                                     text=True, check=True, timeout=10).stdout.strip()
            compiled = subprocess.run([str(self.rustc), '--edition=2024', '-C', 'opt-level=2',
                                       '-A', 'dead_code', str(work / 'main.rs'), '-o', str(self.executable)],
                                      capture_output=True, text=True, timeout=60)
            if compiled.returncode:
                raise RuntimeError('Original plugin contracts compilation failed: ' + compiled.stderr)
            self.identity = {'rustc': version, 'source_sha256': {'domain': sha256(domain).hexdigest(),
                             'plugin_contracts': sha256(plugin).hexdigest(), 'sdk_paths': sha256(sdk_paths).hexdigest()},
                             'domain_excerpt_sha256': sha256(excerpt).hexdigest(),
                             'executable_sha256': sha256(self.executable.read_bytes()).hexdigest(),
                             'business_functions_modified': False}
        except BaseException:
            self.close()
            raise


GENERATIONS = (1, 2, 3, 10, 37, MAX_U64 - 1, MAX_U64)
COMMANDS = (b'/', b'/opt/plugin', b'/opt/plugin-v2/run', b'/a/b', b'/a_b/c:d.Z1')


def random_descriptor(rng, identifier=None):
    return descriptor(identifier if identifier is not None else rng.choice((b'fresh', b'other', b'plugin')),
                      rng.choice(COMMANDS), kind=rng.randrange(5), status=rng.randrange(4),
                      generation=rng.choice(GENERATIONS), protocol=rng.choice((1, 2, 255, 65535)),
                      checksum=bytes([rng.randrange(1, 256)]) * 32)


def random_registry_request(rng, op, rows):
    target = rng.choice([decode(row)['id'] for row in rows] + [b'fresh', b'missing'])
    if op == 1:
        return registry_request(1, candidate=random_descriptor(rng, target))
    if op == 6:
        candidate = random_descriptor(rng, rng.choice((target, target, b'wrong')))
        matching = next((row for row in rows if decode(row)['id'] == target), None)
        if matching is not None and rng.randrange(2):
            current = decode(matching)
            candidate = descriptor(target, rng.choice(COMMANDS), kind=current['kind'],
                                   generation=rng.choice((current['generation'], MAX_U64)),
                                   protocol=rng.choice((1, 65535)))
        return registry_request(6, target, candidate)
    return registry_request(op, target)


class PluginContractsRustDifferentialTests(unittest.TestCase):
    maxDiff = 3000

    @classmethod
    def setUpClass(cls):
        cls.oracle = PluginContractsRustOracle()
        cls.addClassCleanup(cls.oracle.close)
        cls.native = NativeModule(SOURCES, exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)

    def compare(self, commands):
        for start in range(0, len(commands), 32):
            batch = commands[start:start + 32]
            expected = self.oracle.batch(batch)
            actual = self.native.call_many([
                {'function': EXPORTS[0] if name == 'plugin_descriptor' else EXPORTS[1],
                 'arguments': [q, state if name == 'plugin_descriptor' else bytearray(state), bytearray(output)]}
                for name, q, state, output in batch], timeout=15)
            self.assertEqual(len(actual), len(batch))
            self.assertEqual(len(expected), len(batch))
            for index, ((name, q, before, output), observed, reference) in enumerate(zip(batch, actual, expected), start):
                context = (index, name, q[:32].hex(), sha256(before).hexdigest())
                self.assertEqual(observed['abi_status'], 0, context)
                self.assertEqual(observed['result'], int(reference[0]), context)
                self.assertEqual(observed['arguments'][0], q, context)
                self.assertEqual(observed['arguments'][1], bytes.fromhex(reference[1]), context)
                self.assertEqual(observed['arguments'][2], bytes.fromhex(reference[2]), context)
                if observed['result']:
                    self.assertEqual(observed['arguments'][1], before, context)
                    self.assertEqual(observed['arguments'][2], output, context)

    def test_unchanged_original_source_is_bound_and_consumers_use_this_surface(self):
        original = (ROOT / 'crates/heptabao-plugin-contracts/src/lib.rs').read_bytes()
        self.assertEqual(self.oracle.identity['source_sha256']['plugin_contracts'], sha256(original).hexdigest())
        self.assertFalse(self.oracle.identity['business_functions_modified'])
        server = (ROOT / 'crates/heptabao-server/src/service_plugin.rs').read_text()
        host = (ROOT / 'crates/heptabao-plugin-host/src/lib.rs').read_text()
        self.assertIn('PluginDescriptor::new(', server)
        self.assertIn('registry.enable(&id)', server)
        self.assertIn('descriptor.status() != PluginStatus::Enabled', host)
        self.assertIn('operations_are_valid_for_kind(descriptor.kind()', host)

    def test_2048_descriptor_construction_and_replacement_results_match_rust(self):
        rng = random.Random(0xBA0C0171)
        commands = []
        for op in (1, 2):
            for checksum in (bytes(32), DIGEST, bytes(reversed(DIGEST))):
                for protocol in (0, 1, 65535):
                    for generation in (1, MAX_U64 - 1, MAX_U64):
                        source = b'' if op == 1 else descriptor(kind=4, status=3, generation=generation)
                        q = descriptor_request(op, protocol=protocol, checksum=checksum)
                        commands.append(('plugin_descriptor', q, source, SENTINEL))
        for byte in range(256):
            commands.append(('plugin_descriptor', descriptor_request(1, identifier=bytes([byte])), b'', SENTINEL))
        while len(commands) < CORPUS_CASES['descriptors']:
            op = rng.choice((1, 2))
            source = b'' if op == 1 else random_descriptor(rng)
            checksum = bytes(32) if rng.randrange(8) == 0 else rng.randbytes(32)
            q = descriptor_request(op, identifier=rng.choice((b'plugin', b'new_1', b'p' * 64, b'', b'bad id', b'-x')),
                                   command=rng.choice(COMMANDS + (b'/' + b'x' * 1023, b'relative', b'/a//b', b'/a/')),
                                   kind=rng.randrange(5) if op == 1 else 0, checksum=checksum,
                                   protocol=rng.choice((0, 1, 2, 255, 65535)))
            commands.append(('plugin_descriptor', q, source, SENTINEL))
        self.compare(commands)

    def test_2048_registry_operations_full_snapshots_match_original_rust(self):
        rng = random.Random(0xBA0C0172)
        fixtures = []
        for _ in range(96):
            values = [random_descriptor(rng, f'p{i:03d}') for i in range(rng.randrange(17))]
            capacity = sum(len(packed(value)) for value in values) + rng.choice((0, 1, 64, 4096))
            state = store_wire(values, capacity)
            fixtures.append((state, unpack_store(state)))
        command = b'/' + b'x' * 1023
        values = [descriptor(f'p{i:03d}' + 'y' * 60, command, kind=i % 5, status=1,
                             generation=MAX_U64 - 1, protocol=65535) for i in range(512)]
        full = store_wire(values, sum(len(packed(value)) for value in values))
        target = decode(values[-1])['id']
        candidate = descriptor(target, command, kind=511 % 5, generation=MAX_U64)
        commands = [('plugin_registry', q, full, SENTINEL) for q in (
            registry_request(2, target), registry_request(4, target), registry_request(5, target),
            registry_request(6, target, candidate), registry_request(1, candidate=values[0]),
            registry_request(1, candidate=descriptor('new')))]
        while len(commands) < CORPUS_CASES['registry']:
            state, rows = rng.choice(fixtures)
            q = random_registry_request(rng, len(commands) % 6 + 1, rows)
            commands.append(('plugin_registry', q, state, SENTINEL))
        self.compare(commands)

    def test_2048_trace_steps_preserve_revocation_generation_and_metadata(self):
        rng = random.Random(0xBA0C0173)
        rust_states = [store_wire(capacity=(0, 64, 256, 4096, 8192)[i % 5]) for i in range(32)]
        native_states = list(rust_states)
        prefix = [registry_request(1, candidate=descriptor('a', '/old', kind=2)),
                  registry_request(3, 'a'), registry_request(4, 'a'), registry_request(3, 'a'),
                  registry_request(6, 'a', descriptor('a', '/new/path', kind=2, generation=10)),
                  registry_request(2, 'a'),
                  registry_request(6, 'a', descriptor('a', '/', kind=2, generation=MAX_U64)),
                  registry_request(2, 'a'), registry_request(5, 'a'), registry_request(3, 'a'),
                  registry_request(1, candidate=descriptor('a')),
                  registry_request(6, 'a', descriptor('a', kind=2, generation=MAX_U64)),
                  registry_request(1, candidate=descriptor('b', '/b', kind=3, status=1, generation=MAX_U64)),
                  registry_request(2, 'b'), registry_request(4, 'b'), registry_request(5, 'b'),
                  registry_request(5, 'b')]
        count = 0
        for step in range(64):
            commands, cases = [], []
            for index in range(32):
                q = prefix[step] if step < len(prefix) else random_registry_request(
                    rng, rng.randrange(1, 7), unpack_store(rust_states[index]))
                commands.append(('plugin_registry', q, rust_states[index], SENTINEL))
                cases.append({'function': EXPORTS[1],
                              'arguments': [q, bytearray(native_states[index]), bytearray(SENTINEL)]})
            expected = self.oracle.batch(commands)
            actual = self.native.call_many(cases, timeout=15)
            self.assertEqual(len(actual), 32)
            self.assertEqual(len(expected), 32)
            for index, (value, reference) in enumerate(zip(actual, expected)):
                self.assertEqual(value['abi_status'], 0)
                self.assertEqual(value['result'], int(reference[0]), (step, index))
                self.assertEqual(value['arguments'][2], bytes.fromhex(reference[2]), (step, index))
                rust_states[index] = bytes.fromhex(reference[1])
                native_states[index] = value['arguments'][1]
                self.assertEqual(native_states[index], rust_states[index], (step, index))
                count += 1
        self.assertEqual(count, CORPUS_CASES['trace_steps'])

    def test_1024_wire_cases_and_invalid_later_metadata_match_rust(self):
        rng = random.Random(0xBA0C0174)
        pristine = store_wire([descriptor('a', status=1), descriptor('z', status=3, generation=MAX_U64)])
        q = registry_request(3, 'a')
        commands = []
        for size in (0, 1, 15, 16, 79, 80, 1215, 1216, 1217):
            commands.append(('plugin_registry', (q + b'\x00')[:size], pristine, SENTINEL))
        for size in (0, 1, 15, 16, 47, 48, len(pristine) - 1, len(pristine), len(pristine) + 1):
            commands.append(('plugin_registry', q, (pristine + b'\x00')[:size], SENTINEL))
        for size in (0, 1, 47, 1135, 1136, 1137):
            commands.append(('plugin_registry', q, pristine, (SENTINEL + b'\x00')[:size]))
        for byte in range(256):
            commands.append(('plugin_registry', registry_request(2, bytes([byte])), pristine, SENTINEL))
            commands.append(('plugin_descriptor', descriptor_request(1, command=b'/' + bytes([byte])), b'', SENTINEL))
        while len(commands) < CORPUS_CASES['wire_admission']:
            if rng.randrange(2):
                name = 'plugin_registry'
                q = bytearray(random_registry_request(rng, rng.randrange(1, 7), unpack_store(pristine)))
                state = bytearray(pristine)
            else:
                name = 'plugin_descriptor'
                q = bytearray(descriptor_request(2))
                state = bytearray(random_descriptor(rng))
            target = q if rng.randrange(2) else state
            for _ in range(rng.randrange(1, 4)):
                target[rng.randrange(len(target))] = rng.randrange(256)
            commands.append((name, bytes(q), bytes(state), SENTINEL))
        self.compare(commands)


if __name__ == '__main__':
    unittest.main()

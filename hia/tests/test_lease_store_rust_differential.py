"""Complete HIA LeaseStore versus the unchanged original Rust business methods.

Only bounded snapshot admission and byte serialization are adapter code. The
oracle dispatches the six actual LeaseStore methods, including sticky error
mutations; no Python or Rust replacement lifecycle calculates expected results.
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
from hia.tests.test_lease_store import (ROOT, SOURCES, MAX_U64, SENTINEL, request, record, store_wire, unpack_store)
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
    // Preserve all byte counts, boundaries and path separators when probing
    // invalid raw bytes with the actual original ASCII-only domain parsers.
    input.iter().map(|v| if v.is_ascii() { *v as char } else { '\0' }).collect()
}
fn oracle_id(input: &[u8]) -> Result<Id, u32> {
    Id::parse(oracle_ascii_probe(input)).map_err(|error| 4096 | (error as u32 + 1))
}
fn oracle_path(input: &[u8]) -> Result<CanonicalPath, u32> {
    CanonicalPath::parse(oracle_ascii_probe(input)).map_err(|error| 4096 | (error as u32 + 1))
}
fn oracle_id_field(q: &[u8], start: usize, size: usize, needed: bool) -> Result<Option<Id>, u32> {
    if size > 64 || !oracle_zero(&q[start+size..start+64]) { return Err(7); }
    if needed { oracle_id(&q[start..start+size]).map(Some) }
    else if size == 0 { Ok(None) } else { Err(7) }
}
fn oracle_path_field(q: &[u8], size: usize, needed: bool) -> Result<Option<CanonicalPath>, u32> {
    if size > 1024 || !oracle_zero(&q[160+size..]) { return Err(7); }
    if needed { oracle_path(&q[160..160+size]).map(Some) }
    else if size == 0 { Ok(None) } else { Err(7) }
}
fn oracle_request(q: &[u8]) -> Result<(u8, Option<Id>, Option<Id>, Option<CanonicalPath>, LeaseKind, Tick, u64, u64, bool), u32> {
    if q.len() != 1184 || !(1..=6).contains(&q[0]) || q[1] > 1 || q[4] > 1 || q[5] != 0
        || (q[0] != 1 && q[4] != 0) { return Err(7); }
    let id = oracle_id_field(q, 32, q[2] as usize, q[0] < 6)?;
    let owner = oracle_id_field(q, 96, q[3] as usize, q[0] == 1)?;
    let scope = oracle_path_field(q, oracle_u16(q, 6), q[0] == 1 || q[0] == 6)?;
    Ok((q[0], id, owner, scope, if q[4] == 0 { LeaseKind::Secret } else { LeaseKind::Authentication },
        Tick::new(oracle_u64(q, 8)), oracle_u64(q, 16), oracle_u64(q, 24), q[1] == 1))
}
fn oracle_restore(before: &[u8]) -> Option<(LeaseStore, usize)> {
    if before.len() < 16 || &before[..4] != b"HLS1" { return None; }
    let capacity = oracle_u32(before, 4);
    let used = oracle_u32(before, 8);
    let count = oracle_u32(before, 12);
    if capacity > 1048560 || before.len() != 16+capacity || used > capacity || count > 512
        || !oracle_zero(&before[16+used..]) { return None; }
    let data = &before[16..16+used];
    let mut store = LeaseStore::default();
    let mut previous: Option<Id> = None;
    let mut pos = 0;
    for _ in 0..count {
        let header = data.get(pos..pos+40)?;
        let il = header[0] as usize;
        let ol = header[1] as usize;
        let sl = oracle_u16(header, 4);
        if il > 64 || ol > 64 || sl > 1024 || header[2] > 1 || header[3] != 0
            || !oracle_zero(&header[6..8]) || header[8] != 1 || header[9] > 2 || header[10] > 1
            || !oracle_zero(&header[11..16]) || oracle_u64(header, 32) == 0 { return None; }
        pos += 40;
        let id = oracle_id(data.get(pos..pos+il)?).ok()?;
        pos += il;
        let owner = oracle_id(data.get(pos..pos+ol)?).ok()?;
        pos += ol;
        let scope = oracle_path(data.get(pos..pos+sl)?).ok()?;
        pos += sl;
        if previous.as_ref().is_some_and(|old| old >= &id) { return None; }
        store.leases.insert(id.clone(), LeaseRecord { id: id.clone(), owner_entity: owner, scope,
            kind: if header[2] == 0 { LeaseKind::Secret } else { LeaseKind::Authentication },
            state: match header[9] { 0 => LeaseState::Active, 1 => LeaseState::Revoked, 2 => LeaseState::Expired,
                                    _ => unreachable!() },
            issued_at: Tick::new(oracle_u64(header, 16)), expires_at: Tick::new(oracle_u64(header, 24)),
            renewable: header[10] == 1, generation: oracle_u64(header, 32),
        });
        previous = Some(id);
    }
    (pos == data.len()).then_some((store, capacity))
}
fn oracle_record_bytes(value: &LeaseRecord) -> Vec<u8> {
    let id = value.id.as_str().as_bytes();
    let owner = value.owner_entity.as_str().as_bytes();
    let scope = value.scope.as_str().as_bytes();
    let kind = match value.kind { LeaseKind::Secret => 0, LeaseKind::Authentication => 1 };
    let state = match value.state { LeaseState::Active => 0, LeaseState::Revoked => 1, LeaseState::Expired => 2 };
    let mut out = vec![id.len() as u8, owner.len() as u8, kind, 0];
    out.extend_from_slice(&(scope.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&[1, state, u8::from(value.renewable), 0, 0, 0, 0, 0]);
    out.extend_from_slice(&value.issued_at.as_u64().to_le_bytes());
    out.extend_from_slice(&value.expires_at.as_u64().to_le_bytes());
    out.extend_from_slice(&value.generation.to_le_bytes());
    for bytes in [id, owner, scope] { out.extend_from_slice(bytes); }
    out
}
fn oracle_body(store: &LeaseStore) -> Vec<u8> {
    let mut out = Vec::new();
    for (id, value) in &store.leases {
        assert_eq!(id, &value.id, "canonical snapshot ID");
        out.extend_from_slice(&oracle_record_bytes(value));
    }
    out
}
fn oracle_store(body: &[u8], capacity: usize, count: usize) -> Vec<u8> {
    let mut out = b"HLS1".to_vec();
    for value in [capacity, body.len(), count] { out.extend_from_slice(&(value as u32).to_le_bytes()); }
    out.extend_from_slice(body);
    out.resize(16+capacity, 0);
    out
}
fn oracle_view_bytes(view: LeaseView) -> Vec<u8> {
    oracle_record_bytes(&LeaseRecord { id: view.id, owner_entity: view.owner_entity, scope: view.scope,
        kind: view.kind, state: view.state, issued_at: view.issued_at, expires_at: view.expires_at,
        renewable: view.renewable, generation: view.generation })
}
enum OracleValue { Unit, View(LeaseView), Count(usize) }
pub fn oracle_transition(request: &[u8], before: &[u8], old_output: &[u8]) -> (u32, Vec<u8>, Vec<u8>) {
    let reject = |code| (code, before.to_vec(), old_output.to_vec());
    if old_output.len() != 1216 { return reject(7); }
    let (op, id, owner, scope, kind, now, ttl, max_ttl, renewable) = match oracle_request(request) {
        Ok(value) => value, Err(code) => return reject(code),
    };
    let Some((mut store, capacity)) = oracle_restore(before) else { return reject(7); };
    let result = match op {
        1 => store.issue(LeaseIssue { id: id.unwrap(), owner_entity: owner.unwrap(), scope: scope.unwrap(),
                                    kind, issued_at: now, ttl, renewable }).map(OracleValue::View),
        2 => store.validate(id.as_ref().unwrap(), now).map(OracleValue::View),
        3 => store.renew(id.as_ref().unwrap(), now, ttl).map(OracleValue::View),
        4 => store.renew_bounded(id.as_ref().unwrap(), now, ttl, max_ttl).map(OracleValue::View),
        5 => store.revoke(id.as_ref().unwrap()).map(|_| OracleValue::Unit),
        6 => Ok(OracleValue::Count(store.revoke_prefix(scope.as_ref().unwrap()))),
        _ => unreachable!(),
    };
    let body = oracle_body(&store);
    let result = match result {
        Ok(value) => value,
        // Preserve the actual post-error state, including sticky expiry.
        Err(error) => return (error as u32 + 1, oracle_store(&body, capacity, store.leases.len()), old_output.to_vec()),
    };
    if body.len() > capacity || store.leases.len() > 512 { return reject(8); }
    let (kind, payload) = match result {
        OracleValue::Unit => (0, Vec::new()),
        OracleValue::View(view) => (1, oracle_view_bytes(view)),
        OracleValue::Count(count) => (2, (count as u64).to_le_bytes().to_vec()),
    };
    let mut output = vec![0u8; 1216];
    output[0] = kind;
    output[8..12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    output[16..16+payload.len()].copy_from_slice(&payload);
    (0, oracle_store(&body, capacity, store.leases.len()), output)
}
'''

MAIN = r'''
#![forbid(unsafe_code)]
extern crate self as heptabao_domain;
mod domain;
mod lease;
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
        assert_eq!(fields[0], "lease_store");
        let (status, after, response) = lease::oracle_transition(&unhex(fields[1]), &unhex(fields[2]), &unhex(fields[3]));
        writeln!(output, "{status}\t{}\t{}", hex(&after), hex(&response))?;
    }
    output.flush()
}
'''


class LeaseStoreRustOracle(RustOracle):
    def __init__(self, rustc=None):
        selected = rustc or os.environ.get('HEPTABAO_RUSTC') or shutil.which('rustc')
        if selected is None:
            raise RuntimeError('Set HEPTABAO_RUSTC; actual Rust differential execution is required')
        self.rustc = Path(selected).resolve()
        self._temporary = tempfile.TemporaryDirectory(prefix='heptabao-lease-store-oracle-')
        work = Path(self._temporary.name)
        try:
            domain = (ROOT / 'crates/heptabao-domain/src/lib.rs').read_bytes()
            lease = (ROOT / 'crates/heptabao-lease/src/lib.rs').read_bytes()
            excerpt = domain[domain.index(b'pub const MAX_ID_BYTES'):
                             domain.index(b'#[derive(Clone, Eq, PartialEq)]\npub struct SecretValue')]
            (work / 'domain.rs').write_bytes(b'use std::error::Error;\nuse std::fmt;\n' + excerpt)
            (work / 'lease.rs').write_bytes(lease + ADAPTER.encode())
            (work / 'main.rs').write_text(MAIN)
            self.executable = work / 'oracle'
            version = subprocess.run([str(self.rustc), '--version'], capture_output=True,
                                     text=True, check=True, timeout=10).stdout.strip()
            compiled = subprocess.run([str(self.rustc), '--edition=2024', '-C', 'opt-level=2',
                                       '-A', 'dead_code', str(work / 'main.rs'), '-o', str(self.executable)],
                                      capture_output=True, text=True, timeout=60)
            if compiled.returncode:
                raise RuntimeError('Original lease-store Rust compilation failed: ' + compiled.stderr)
            self.identity = {'rustc': version, 'source_sha256': {'domain': sha256(domain).hexdigest(),
                             'lease': sha256(lease).hexdigest()}, 'domain_excerpt_sha256': sha256(excerpt).hexdigest(),
                             'executable_sha256': sha256(self.executable.read_bytes()).hexdigest(),
                             'business_functions_modified': False}
        except BaseException:
            self.close()
            raise


TICKS = (0, 1, 5, 6, 14, 15, 25, MAX_U64 - 1, MAX_U64)
SCOPES = [b'/', b'/secret', b'/secret/app', b'/secret/application', b'/secret/app/config',
          b'/x', b'/x/y', b'/outside', b'/x:y.Z1']


def random_request(rng, op, rows):
    identifier = rng.choice([row['id'] for row in rows] + [b'fresh', b'missing'])
    scopes = [row['scope'] for row in rows] + SCOPES
    now, ttl, max_ttl = rng.choice(TICKS), rng.choice(TICKS), rng.choice(TICKS)
    if op == 1:
        return request(1, identifier, rng.choice((b'alice', b'bob', b'team')), rng.choice(scopes),
                       kind=rng.randrange(2), now=now, ttl=ttl, max_ttl=max_ttl, renewable=bool(rng.randrange(2)))
    if op == 6:
        return request(6, scope=rng.choice(scopes), now=now, ttl=ttl, max_ttl=max_ttl, renewable=bool(rng.randrange(2)))
    return request(op, identifier, now=now, ttl=ttl, max_ttl=max_ttl, renewable=bool(rng.randrange(2)))


class LeaseStoreRustDifferentialTests(unittest.TestCase):
    maxDiff = 3000

    @classmethod
    def setUpClass(cls):
        cls.oracle = LeaseStoreRustOracle()
        cls.addClassCleanup(cls.oracle.close)
        cls.native = NativeModule(SOURCES, exports=('lease_store_transition',))
        cls.addClassCleanup(cls.native.close)

    def compare(self, triples):
        for start in range(0, len(triples), 32):
            batch = triples[start:start + 32]
            expected = self.oracle.batch([('lease_store', q, state, output) for q, state, output in batch])
            actual = self.native.call_many([{'function': 'lease_store_transition',
                                             'arguments': [q, bytearray(state), bytearray(output)]}
                                            for q, state, output in batch], timeout=15)
            for index, ((q, before, output), observed, reference) in enumerate(zip(batch, actual, expected), start):
                context = (index, q[:32].hex(), sha256(before).hexdigest())
                self.assertEqual(observed['abi_status'], 0, context)
                self.assertEqual(observed['result'], int(reference[0]), context)
                self.assertEqual(observed['arguments'][0], q, context)
                self.assertEqual(observed['arguments'][1], bytes.fromhex(reference[1]), context)
                self.assertEqual(observed['arguments'][2], bytes.fromhex(reference[2]), context)
                if observed['result']:
                    self.assertEqual(observed['arguments'][2], output, context)
                    if observed['result'] != 5:
                        self.assertEqual(observed['arguments'][1], before, context)

    def test_original_rust_methods_and_published_lifecycle_are_bound(self):
        original = (ROOT / 'crates/heptabao-lease/src/lib.rs').read_bytes()
        self.assertEqual(self.oracle.identity['source_sha256']['lease'], sha256(original).hexdigest())
        self.assertFalse(self.oracle.identity['business_functions_modified'])
        callers = set()
        for function in self.native.program.as_dict()['functions']:
            if function['name'].startswith('lease_store_'):
                for block in function['blocks']:
                    for op in block['ops']:
                        if op['op'] == 'call' and op['attrs']['function'] == 'transition':
                            callers.add(function['name'])
        self.assertEqual(callers, {'lease_store_execute_record', 'lease_store_lifecycle_valid'})

    def test_2048_complete_views_and_error_state_mutations_match_rust(self):
        rng = random.Random(0xBA01EA51)
        fixtures = []
        for _ in range(96):
            rows = [record(f'l{i:03d}', rng.choice(('alice', 'bob', 'team')), rng.choice(SCOPES),
                           kind=rng.randrange(2), issued=rng.choice(TICKS), expires=rng.choice(TICKS),
                           generation=rng.choice((1, 9, MAX_U64 - 1, MAX_U64)),
                           state=rng.choice((0, 0, 1, 2)), renewable=bool(rng.randrange(2)))
                    for i in range(rng.randrange(17))]
            capacity = sum(map(len, rows)) + rng.choice((0, 1, 64, 4096))
            before = store_wire(rows, capacity)
            fixtures.append((before, unpack_store(before)))
        scope, owner = b'/' + b'x' * 1023, b'e' * 64
        rows = [record((f'l{i:03d}' + 'y' * 60).encode(), owner, scope, kind=i % 2,
                       issued=MAX_U64, expires=MAX_U64, generation=MAX_U64) for i in range(512)]
        full = store_wire(rows, sum(map(len, rows)))
        first_id = b'l000' + b'y' * 60
        triples = [(q, full, SENTINEL) for q in [request(6, scope=scope),
                   request(2, first_id, now=MAX_U64 - 1), request(2, first_id, now=MAX_U64),
                   request(3, first_id, now=MAX_U64, ttl=1),
                   request(4, first_id, now=MAX_U64, ttl=1, max_ttl=1),
                   request(1, first_id, 'alice', '/', now=MAX_U64, ttl=1),
                   request(1, 'fresh', 'alice', '/', now=1, ttl=1),
                   request(1, 'fresh', 'alice', '/', now=MAX_U64, ttl=1)]]
        while len(triples) < CORPUS_CASES['transitions']:
            before, rows = rng.choice(fixtures)
            triples.append((random_request(rng, len(triples) % 6 + 1, rows), before, SENTINEL))
        self.compare(triples)

    def test_2048_trace_steps_retain_sticky_expiry_and_prefix_revocation(self):
        rng = random.Random(0xBA01EA52)
        rust_states = [store_wire(capacity=(0, 64, 256, 4096, 8192)[i % 5]) for i in range(32)]
        native_states = list(rust_states)
        prefix = [request(1, 'a', 'alice', '/app', now=5, ttl=10, renewable=True),
                  request(1, 'b', 'bob', '/app/sub', kind=1, now=5, ttl=10, renewable=True),
                  request(1, 'c', 'alice', '/application', now=5, ttl=100),
                  request(2, 'a', now=14), request(2, 'a', now=15), request(2, 'a', now=0),
                  request(3, 'b', now=15, ttl=1), request(3, 'b', now=0, ttl=1),
                  request(1, 'd', 'bob', '/app/late', kind=1, now=5, ttl=100, renewable=True),
                  request(4, 'd', now=25, ttl=MAX_U64, max_ttl=20), request(6, scope='/app'),
                  request(1, 'e', 'erin', '/app/active', now=0, ttl=MAX_U64, renewable=True),
                  request(6, scope='/app'), request(5, 'e'),
                  request(1, 'f', 'frank', '/outer', now=5, ttl=10, renewable=True),
                  request(4, 'f', now=10, ttl=5, max_ttl=20),
                  request(4, 'f', now=14, ttl=50, max_ttl=20),
                  request(4, 'f', now=24, ttl=50, max_ttl=20),
                  request(4, 'f', now=25, ttl=50, max_ttl=20),
                  request(6, scope='/'), request(1, 'c', 'alice', '/', now=MAX_U64, ttl=0),
                  request(1, 'c', 'alice', '/', now=MAX_U64, ttl=1)]
        count = 0
        for step in range(64):
            commands, cases = [], []
            for index in range(32):
                q = prefix[step] if step < len(prefix) else random_request(
                    rng, rng.randrange(1, 7), unpack_store(rust_states[index]))
                commands.append(('lease_store', q, rust_states[index], SENTINEL))
                cases.append({'function': 'lease_store_transition',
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

    def test_1024_wire_cases_reject_bad_scopes_records_and_partial_snapshots(self):
        rng = random.Random(0xBA01EA53)
        before = store_wire([record('a', 'alice', '/secret/app'),
                             record('b', 'bob', '/secret/application', kind=1, state=2, generation=MAX_U64),
                             record('c', 'carol', '/secret/app/x', state=1)])
        rows = unpack_store(before)
        good = request(2, 'a', now=10)
        triples = []
        for size in [0, 1, 7, 8, 15, 16, 31, 32, 159, 160, 1183, 1184, 1185, 1200]:
            triples.append(((good + bytes(1200))[:size], before, SENTINEL))
        for size in [0, 1, 7, 8, 15, 16, 39, 40, len(before) - 1, len(before), len(before) + 1]:
            triples.append((good, (before + b'\x00')[:size], SENTINEL))
        for size in [0, 1, 16, 1215, 1216, 1217]:
            triples.append((good, before, (SENTINEL + b'\x00')[:size]))
        for byte in range(256):
            triples.append((request(2, bytes([byte]), now=10), before, SENTINEL))
            triples.append((request(6, scope=b'/' + bytes([byte])), before, SENTINEL))
        while len(triples) < CORPUS_CASES['wire_admission']:
            q, state = bytearray(random_request(rng, rng.randrange(1, 7), rows)), bytearray(before)
            target = q if rng.randrange(2) else state
            for _ in range(rng.randrange(1, 4)):
                target[rng.randrange(len(target))] = rng.randrange(256)
            triples.append((bytes(q), bytes(state), SENTINEL))
        self.compare(triples)


if __name__ == '__main__':
    unittest.main()

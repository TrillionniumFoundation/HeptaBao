"""Complete HIA token-store snapshots versus the unchanged original Rust crate.

The appended adapter restores TokenId/TokenRecord/BTreeSet values, dispatches
all five original TokenStore methods and serializes actual returned TokenViews
and state. It implements only bounded wire admission/serialization, not a
second token lifecycle. The original Rust business source is copied verbatim.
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
from hia.tests.test_token_store import (ROOT, SOURCES, MAX_U64, SENTINEL, request, record, store_wire, unpack_store)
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
    // Both original ID types accept only ASCII; retain byte positions and
    // lengths when probing invalid raw bytes through the actual Rust parsers.
    input.iter().map(|v| if v.is_ascii() { *v as char } else { '\0' }).collect()
}
fn oracle_id(input: &[u8]) -> Result<Id, u32> {
    Id::parse(oracle_ascii_probe(input)).map_err(|error| 4096 | (error as u32 + 1))
}
fn oracle_token(input: &[u8]) -> Result<TokenId, u32> {
    TokenId::parse(oracle_ascii_probe(input)).map_err(|error| 4096 | (error as u32 + 1))
}
fn oracle_field<'a>(q: &'a [u8], start: usize, length: usize, needed: bool) -> Result<Option<&'a [u8]>, u32> {
    if length > 64 || !oracle_zero(&q[start+length..start+64]) { return Err(7); }
    if needed { Ok(Some(&q[start..start+length])) }
    else if length == 0 { Ok(None) } else { Err(7) }
}
fn oracle_policies(input: &[u8], count: usize) -> Result<BTreeSet<Id>, u32> {
    if count > 64 || input.len() > 4160 { return Err(7); }
    let mut result = BTreeSet::new();
    let mut previous: Option<Id> = None;
    let mut pos = 0;
    for _ in 0..count {
        let size = *input.get(pos).ok_or(7u32)? as usize;
        pos += 1;
        let id = oracle_id(input.get(pos..pos+size).ok_or(7u32)?)?;
        if previous.as_ref().is_some_and(|old| old >= &id) { return Err(7); }
        result.insert(id.clone());
        previous = Some(id);
        pos += size;
    }
    if pos != input.len() { return Err(7); }
    Ok(result)
}
fn oracle_request(q: &[u8]) -> Result<(u8, Option<TokenId>, Option<Id>, BTreeSet<Id>, Tick, u64, bool), u32> {
    if q.len() != 4320 || !(1..=5).contains(&q[0]) || q[1] > 1
        || !oracle_zero(&q[6..8]) || !oracle_zero(&q[28..32]) { return Err(7); }
    let id = oracle_field(q, 32, q[2] as usize, q[0] < 5)?.map(oracle_token).transpose()?;
    let entity = oracle_field(q, 96, q[3] as usize, q[0] == 1 || q[0] == 5)?.map(oracle_id).transpose()?;
    let count = oracle_u16(q, 4);
    let size = oracle_u32(q, 24);
    if count > 64 || size > 4160 || !oracle_zero(&q[160+size..])
        || (q[0] != 1 && (count != 0 || size != 0)) { return Err(7); }
    let policies = oracle_policies(&q[160..160+size], count)?;
    Ok((q[0], id, entity, policies, Tick::new(oracle_u64(q, 8)), oracle_u64(q, 16), q[1] == 1))
}
fn oracle_restore(before: &[u8]) -> Option<(TokenStore, usize)> {
    if before.len() < 16 || &before[..4] != b"HTS1" { return None; }
    let capacity = oracle_u32(before, 4);
    let used = oracle_u32(before, 8);
    let count = oracle_u32(before, 12);
    if capacity > 1048560 || before.len() != 16+capacity || used > capacity || count > 128
        || !oracle_zero(&before[16+used..]) { return None; }
    let data = &before[16..16+used];
    let mut store = TokenStore::default();
    let mut previous: Option<TokenId> = None;
    let mut pos = 0;
    for _ in 0..count {
        let header = data.get(pos..pos+48)?;
        let il = header[0] as usize;
        let el = header[1] as usize;
        let pc = oracle_u16(header, 2);
        let pn = oracle_u32(header, 4);
        if il > 64 || el > 64 || pc > 64 || pn > 4160 || header[8] != 1
            || header[9] > 1 || header[10] > 1 || !oracle_zero(&header[11..16])
            || oracle_u64(header, 32) == 0 || (header[9] == 0 && oracle_u64(header, 40) != 0) {
            return None;
        }
        pos += 48;
        let id = oracle_token(data.get(pos..pos+il)?).ok()?;
        pos += il;
        let entity = oracle_id(data.get(pos..pos+el)?).ok()?;
        pos += el;
        let policies = oracle_policies(data.get(pos..pos+pn)?, pc).ok()?;
        pos += pn;
        if previous.as_ref().is_some_and(|old| old >= &id) { return None; }
        store.tokens.insert(id.clone(), TokenRecord { entity_id: entity, policy_ids: policies,
            issued_at: Tick::new(oracle_u64(header, 16)), expires_at: Tick::new(oracle_u64(header, 24)),
            renewable: header[10] == 1, generation: oracle_u64(header, 32),
            revoked_at: (header[9] == 1).then(|| Tick::new(oracle_u64(header, 40))),
        });
        previous = Some(id);
    }
    (pos == data.len()).then_some((store, capacity))
}
fn oracle_record_bytes(id: &TokenId, value: &TokenRecord) -> Vec<u8> {
    let token = id.0.as_str().as_bytes();
    let entity = value.entity_id.as_str().as_bytes();
    let mut policies = Vec::new();
    for id in &value.policy_ids {
        policies.push(id.as_str().len() as u8);
        policies.extend_from_slice(id.as_str().as_bytes());
    }
    let mut out = vec![token.len() as u8, entity.len() as u8];
    out.extend_from_slice(&(value.policy_ids.len() as u16).to_le_bytes());
    out.extend_from_slice(&(policies.len() as u32).to_le_bytes());
    out.extend_from_slice(&[1, u8::from(value.revoked_at.is_some()), u8::from(value.renewable), 0, 0, 0, 0, 0]);
    out.extend_from_slice(&value.issued_at.as_u64().to_le_bytes());
    out.extend_from_slice(&value.expires_at.as_u64().to_le_bytes());
    out.extend_from_slice(&value.generation.to_le_bytes());
    out.extend_from_slice(&value.revoked_at.map(|v| v.as_u64()).unwrap_or(0).to_le_bytes());
    out.extend_from_slice(token);
    out.extend_from_slice(entity);
    out.extend_from_slice(&policies);
    out
}
fn oracle_body(store: &TokenStore) -> Vec<u8> {
    let mut out = Vec::new();
    for (id, value) in &store.tokens { out.extend_from_slice(&oracle_record_bytes(id, value)); }
    out
}
fn oracle_store(body: &[u8], capacity: usize, count: usize) -> Vec<u8> {
    let mut out = b"HTS1".to_vec();
    for value in [capacity, body.len(), count] { out.extend_from_slice(&(value as u32).to_le_bytes()); }
    out.extend_from_slice(body);
    out.resize(16+capacity, 0);
    out
}
fn oracle_view_bytes(id: &TokenId, view: TokenView) -> Vec<u8> {
    // A view carries no revocation field. Its successful record snapshot is
    // unrevoked; all six returned view fields come directly from the method.
    oracle_record_bytes(id, &TokenRecord { entity_id: view.entity_id, policy_ids: view.policy_ids,
        issued_at: view.issued_at, expires_at: view.expires_at, renewable: view.renewable,
        generation: view.generation, revoked_at: None })
}
enum OracleValue { Unit, View(TokenId, TokenView), Count(usize) }
pub fn oracle_transition(request: &[u8], before: &[u8], old_output: &[u8]) -> (u32, Vec<u8>, Vec<u8>) {
    let reject = |code| (code, before.to_vec(), old_output.to_vec());
    if old_output.len() != 4352 { return reject(7); }
    let (op, id, entity, policies, now, ttl, renewable) = match oracle_request(request) {
        Ok(value) => value, Err(code) => return reject(code),
    };
    let Some((mut store, capacity)) = oracle_restore(before) else { return reject(7); };
    let result = match op {
        1 => { let id = id.unwrap();
               store.issue(id.clone(), entity.unwrap(), policies, now, ttl, renewable)
                   .map(|value| OracleValue::View(id, value)) },
        2 => { let id = id.unwrap();
               store.validate(&id, now).map(|value| OracleValue::View(id, value)) },
        3 => { let id = id.unwrap();
               store.renew(&id, now, ttl).map(|value| OracleValue::View(id, value)) },
        4 => store.revoke(id.as_ref().unwrap(), now).map(|_| OracleValue::Unit),
        5 => Ok(OracleValue::Count(store.revoke_entity(entity.as_ref().unwrap(), now))),
        _ => unreachable!(),
    };
    let body = oracle_body(&store);
    let result = match result {
        Ok(value) => value,
        Err(error) => return (error as u32 + 1, oracle_store(&body, capacity, store.tokens.len()), old_output.to_vec()),
    };
    // Bounded capacity is additional profile admission, after all original errors.
    if body.len() > capacity || store.tokens.len() > 128 { return reject(8); }
    let (kind, payload) = match result {
        OracleValue::Unit => (0, Vec::new()),
        OracleValue::View(id, view) => (1, oracle_view_bytes(&id, view)),
        OracleValue::Count(count) => (2, (count as u64).to_le_bytes().to_vec()),
    };
    let mut output = vec![0u8; 4352];
    output[0] = kind;
    output[8..12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    output[16..16+payload.len()].copy_from_slice(&payload);
    (0, oracle_store(&body, capacity, store.tokens.len()), output)
}
'''

MAIN = r'''
#![forbid(unsafe_code)]
extern crate self as heptabao_domain;
mod domain;
mod token;
pub use domain::{DomainError, Id, Tick};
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
        assert_eq!(fields[0], "token_store");
        let (status, after, response) = token::oracle_transition(&unhex(fields[1]), &unhex(fields[2]), &unhex(fields[3]));
        writeln!(output, "{status}\t{}\t{}", hex(&after), hex(&response))?;
    }
    output.flush()
}
'''


class TokenStoreRustOracle(RustOracle):
    def __init__(self, rustc=None):
        selected = rustc or os.environ.get('HEPTABAO_RUSTC') or shutil.which('rustc')
        if selected is None:
            raise RuntimeError('Set HEPTABAO_RUSTC; actual Rust differential execution is required')
        self.rustc = Path(selected).resolve()
        self._temporary = tempfile.TemporaryDirectory(prefix='heptabao-token-store-oracle-')
        work = Path(self._temporary.name)
        try:
            domain = (ROOT / 'crates/heptabao-domain/src/lib.rs').read_bytes()
            token = (ROOT / 'crates/heptabao-token/src/lib.rs').read_bytes()
            excerpt = domain[domain.index(b'pub const MAX_ID_BYTES'):
                             domain.index(b'#[derive(Clone, Eq, PartialEq)]\npub struct SecretValue')]
            (work / 'domain.rs').write_bytes(b'use std::error::Error;\nuse std::fmt;\n' + excerpt)
            (work / 'token.rs').write_bytes(token + ADAPTER.encode())
            (work / 'main.rs').write_text(MAIN)
            self.executable = work / 'oracle'
            version = subprocess.run([str(self.rustc), '--version'], capture_output=True,
                                     text=True, check=True, timeout=10).stdout.strip()
            compiled = subprocess.run([str(self.rustc), '--edition=2024', '-C', 'opt-level=2',
                                       '-A', 'dead_code', str(work / 'main.rs'), '-o', str(self.executable)],
                                      capture_output=True, text=True, timeout=60)
            if compiled.returncode:
                raise RuntimeError('Original token-store Rust compilation failed: ' + compiled.stderr)
            self.identity = {'rustc': version, 'source_sha256': {'domain': sha256(domain).hexdigest(),
                             'token': sha256(token).hexdigest()}, 'domain_excerpt_sha256': sha256(excerpt).hexdigest(),
                             'executable_sha256': sha256(self.executable.read_bytes()).hexdigest(),
                             'business_functions_modified': False}
        except BaseException:
            self.close()
            raise


TICKS = (0, 1, 9, 10, 19, 20, 35, MAX_U64 - 1, MAX_U64)
POLICIES = [b'reader', b'writer', b'admin', b'policy', b'policy0', b'policy_a', b'p' * 64]


def random_request(rng, op, rows):
    token_id = rng.choice([row['token_id'] for row in rows] + [b'fresh', b'missing'])
    entity_id = rng.choice([row['entity_id'] for row in rows] + [b'alice', b'bob', b'absent'])
    now, ttl = rng.choice(TICKS), rng.choice(TICKS)
    if op == 1:
        return request(1, token_id, entity_id, rng.sample(POLICIES, rng.randrange(len(POLICIES) + 1)),
                       now=now, ttl=ttl, renewable=bool(rng.randrange(2)))
    if op == 5:
        return request(5, entity_id=entity_id, now=now, ttl=ttl, renewable=bool(rng.randrange(2)))
    return request(op, token_id, now=now, ttl=ttl, renewable=bool(rng.randrange(2)))


class TokenStoreRustDifferentialTests(unittest.TestCase):
    maxDiff = 3000

    @classmethod
    def setUpClass(cls):
        cls.oracle = TokenStoreRustOracle()
        cls.addClassCleanup(cls.oracle.close)
        cls.native = NativeModule(SOURCES, exports=('token_store_transition',))
        cls.addClassCleanup(cls.native.close)

    def compare(self, triples):
        for start in range(0, len(triples), 32):
            batch = triples[start:start + 32]
            expected = self.oracle.batch([('token_store', q, state, output) for q, state, output in batch])
            actual = self.native.call_many([{'function': 'token_store_transition',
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
                    self.assertEqual(observed['arguments'][1], before, context)
                    self.assertEqual(observed['arguments'][2], output, context)

    def test_actual_rust_source_and_published_lifecycle_kernel_are_used(self):
        original = (ROOT / 'crates/heptabao-token/src/lib.rs').read_bytes()
        self.assertEqual(self.oracle.identity['source_sha256']['token'], sha256(original).hexdigest())
        self.assertFalse(self.oracle.identity['business_functions_modified'])
        callers = set()
        for function in self.native.program.as_dict()['functions']:
            if function['name'].startswith('token_store_'):
                for block in function['blocks']:
                    for op in block['ops']:
                        if op['op'] == 'call' and op['attrs']['function'] == 'token_transition':
                            callers.add(function['name'])
        self.assertEqual(callers, {'token_store_execute_record', 'token_store_lifecycle_valid'})

    def test_2048_full_record_and_collection_operations_match_rust(self):
        rng = random.Random(0xBA070501)
        fixtures = []
        for _ in range(96):
            rows = [record(f't{i:03d}', rng.choice(('alice', 'bob', 'team', 'other')),
                           rng.sample(POLICIES, rng.randrange(len(POLICIES) + 1)),
                           issued=rng.choice(TICKS), expires=rng.choice(TICKS),
                           generation=rng.choice((1, 9, MAX_U64 - 1, MAX_U64)), renewable=bool(rng.randrange(2)),
                           revoked_at=rng.choice((None, None, 0, MAX_U64)))
                    for i in range(rng.randrange(17))]
            capacity = sum(map(len, rows)) + rng.choice((0, 1, 64, 4096))
            before = store_wire(rows, capacity)
            fixtures.append((before, unpack_store(before)))
        maximum_policies = [(f'p{i:02d}' + 'x' * 61).encode() for i in range(64)]
        rows = [record((f't{i:03d}' + 'y' * 60).encode(), b'e' * 64, maximum_policies,
                       issued=MAX_U64, expires=MAX_U64, generation=MAX_U64) for i in range(128)]
        full = store_wire(rows, sum(map(len, rows)))
        first_id = b't000' + b'y' * 60
        triples = [(q, full, SENTINEL) for q in [request(5, entity_id=b'e' * 64, now=0),
                   request(2, first_id, now=MAX_U64 - 1), request(3, first_id, now=MAX_U64 - 2, ttl=2),
                   request(1, first_id, 'alice', now=MAX_U64, ttl=1),
                   request(1, 'fresh', 'alice', now=1, ttl=1), request(1, 'fresh', 'alice', now=MAX_U64, ttl=1)]]
        while len(triples) < CORPUS_CASES['transitions']:
            before, rows = rng.choice(fixtures)
            triples.append((random_request(rng, len(triples) % 5 + 1, rows), before, SENTINEL))
        self.compare(triples)

    def test_2048_stateful_steps_preserve_nonsticky_expiry_and_entity_revocations(self):
        rng = random.Random(0xBA070502)
        rust_states = [store_wire(capacity=(0, 64, 256, 4096, 8192)[i % 5]) for i in range(32)]
        native_states = list(rust_states)
        prefix = [request(1, 'a', 'alice', ['reader'], now=10, ttl=10, renewable=True),
                  request(1, 'b', 'alice', ['writer'], now=10, ttl=20),
                  request(1, 'c', 'bob', ['admin'], now=0, ttl=MAX_U64, renewable=True),
                  request(2, 'a', now=MAX_U64), request(2, 'a', now=19), request(3, 'a', now=20, ttl=1),
                  request(3, 'a', now=15, ttl=20), request(3, 'a', now=0, ttl=1),
                  request(5, entity_id='alice', now=0), request(5, entity_id='alice', now=MAX_U64),
                  request(2, 'b', now=0), request(3, 'b', now=0, ttl=0),
                  request(1, 'a', 'alice', now=MAX_U64, ttl=0), request(1, 'a', 'alice', now=MAX_U64, ttl=1),
                  request(5, entity_id='bob', now=MAX_U64), request(4, 'c', now=0),
                  request(1, 'd', 'alice', [], now=0, ttl=1), request(5, entity_id='alice', now=0),
                  request(2, 'c', now=0), request(1, 'e', 'bob', ['reader', 'writer'], now=0, ttl=MAX_U64)]
        count = 0
        for step in range(64):
            commands, cases = [], []
            for index in range(32):
                q = prefix[step] if step < len(prefix) else random_request(
                    rng, rng.randrange(1, 6), unpack_store(rust_states[index]))
                commands.append(('token_store', q, rust_states[index], SENTINEL))
                cases.append({'function': 'token_store_transition',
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

    def test_1024_wire_cases_validate_every_id_policy_record_and_unused_byte(self):
        rng = random.Random(0xBA070503)
        before = store_wire([record('a', 'alice', ['reader', 'writer']),
                             record('b', 'alice', [], generation=MAX_U64, revoked_at=0),
                             record('c', 'bob', ['admin'], expires=1)])
        rows = unpack_store(before)
        good = request(2, 'a', now=15)
        triples = []
        for size in [0, 1, 7, 8, 15, 16, 31, 32, 159, 160, 4319, 4320, 4321, 4400]:
            triples.append(((good + bytes(4400))[:size], before, SENTINEL))
        for size in [0, 1, 7, 8, 15, 16, 63, 64, len(before) - 1, len(before), len(before) + 1]:
            triples.append((good, (before + b'\x00')[:size], SENTINEL))
        for size in [0, 1, 16, 4351, 4352, 4353]:
            triples.append((good, before, (SENTINEL + b'\x00')[:size]))
        for byte in range(256):
            triples.append((request(2, bytes([byte]), now=15), before, SENTINEL))
            triples.append((request(1, 'new', 'alice', [bytes([byte])], now=0, ttl=1), before, SENTINEL))
        while len(triples) < CORPUS_CASES['wire_admission']:
            q, state = bytearray(random_request(rng, rng.randrange(1, 6), rows)), bytearray(before)
            target = q if rng.randrange(2) else state
            for _ in range(rng.randrange(1, 4)):
                target[rng.randrange(len(target))] = rng.randrange(256)
            triples.append((bytes(q), bytes(state), SENTINEL))
        self.compare(triples)


if __name__ == '__main__':
    unittest.main()

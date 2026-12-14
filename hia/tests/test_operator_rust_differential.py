"""Execute unchanged original operator business methods against HIA results.

The entire original operator module is compiled verbatim, including its own
three regression tests. The adapter only admits the bounded byte format,
restores/serializes actual records and calls the original methods. It never
substitutes an action classifier or a reconciliation algorithm.
"""
from __future__ import annotations

from hashlib import sha256
from itertools import product
import os
from pathlib import Path
import random
import shutil
import struct
import subprocess
import tempfile
import unittest

from hia.tests.rust_oracle import RustOracle
from hia.tests.test_operator import (ROOT, SOURCES, EXPORTS, MAX_CAPACITY, RECORD_SIZE,
                                     REQUEST_SIZE, SENTINEL, record, record_key,
                                     store_wire, request, rows)
from hia.tools.native import NativeModule

CORPUS_CASES = {'constructors': 1024, 'actions': 2048, 'transitions': 2048,
                'trace_steps': 1024, 'wire_admission': 1024}

ADAPTER = r'''

fn oracle_u32(raw: &[u8], offset: usize) -> usize {
    u32::from_le_bytes(raw[offset..offset+4].try_into().unwrap()) as usize
}
fn oracle_zero(raw: &[u8]) -> bool { raw.iter().all(|byte| *byte == 0) }
fn oracle_id(raw: &[u8]) -> Result<Id, u32> {
    Id::parse(std::str::from_utf8(raw).map_err(|_| 4u32)?).map_err(|_| 4)
}
fn oracle_resolution(value: u8) -> Option<Resolution> {
    match value {
        1 => Some(Resolution::ConfirmedCommitted),
        2 => Some(Resolution::ConfirmedNotCommitted),
        3 => Some(Resolution::Compensated),
        _ => None,
    }
}
fn oracle_decode(raw: &[u8]) -> Result<OutcomeRecord, u32> {
    if raw.len() != 136 { return Err(4); }
    let request_len = raw[0] as usize;
    let reference_len = raw[1] as usize;
    if request_len > 64 || reference_len > 64 || raw[2] > 1 || raw[3] > 2 || raw[4] > 3
        || !oracle_zero(&raw[5..8]) || !oracle_zero(&raw[8+request_len..72])
        || !oracle_zero(&raw[72+reference_len..136]) { return Err(4); }
    let request_id = oracle_id(&raw[8..8+request_len])?;
    let recovery_reference = if reference_len == 0 { None }
        else { Some(oracle_id(&raw[72..72+reference_len])?) };
    Ok(OutcomeRecord {
        request_id,
        phase: if raw[2] == 0 { EffectPhase::BeforeEntry } else { EffectPhase::Entered },
        commit_state: match raw[3] {
            0 => CommitState::NotCommitted, 1 => CommitState::Committed, 2 => CommitState::Unknown,
            _ => unreachable!(),
        },
        recovery_reference,
        resolution: oracle_resolution(raw[4]),
    })
}
fn oracle_encode(record: &OutcomeRecord) -> Vec<u8> {
    let mut output = vec![0u8; 136];
    let request_id = record.request_id.as_str().as_bytes();
    let reference = record.recovery_reference.as_ref().map(|id| id.as_str().as_bytes()).unwrap_or(b"");
    output[0] = request_id.len() as u8;
    output[1] = reference.len() as u8;
    output[2] = match record.phase { EffectPhase::BeforeEntry => 0, EffectPhase::Entered => 1 };
    output[3] = match record.commit_state {
        CommitState::NotCommitted => 0, CommitState::Committed => 1, CommitState::Unknown => 2,
    };
    output[4] = match record.resolution {
        None => 0, Some(Resolution::ConfirmedCommitted) => 1,
        Some(Resolution::ConfirmedNotCommitted) => 2, Some(Resolution::Compensated) => 3,
    };
    output[8..8+request_id.len()].copy_from_slice(request_id);
    output[72..72+reference.len()].copy_from_slice(reference);
    output
}
pub fn oracle_create(kind: u32, identifier: &[u8], reference: &[u8], old_output: &[u8]) -> (u32, Vec<u8>) {
    let reject = || (4, old_output.to_vec());
    if old_output.len() != 136 || kind > 2 { return reject(); }
    let Ok(id) = oracle_id(identifier) else { return reject(); };
    let record = if kind == 2 {
        let Ok(recovery) = oracle_id(reference) else { return reject(); };
        OutcomeRecord::unknown_after_entry(id, recovery)
    } else {
        if !reference.is_empty() { return reject(); }
        if kind == 0 { OutcomeRecord::before_entry(id) } else { OutcomeRecord::committed(id) }
    };
    (0, oracle_encode(&record))
}
pub fn oracle_action(raw: &[u8]) -> u32 {
    let Ok(record) = oracle_decode(raw) else { return 0x80000004; };
    match record.action() {
        OperatorAction::RetryAllowed => 0, OperatorAction::DoNotRetry => 1,
        OperatorAction::AuthoritativeReadback => 2, OperatorAction::Reconcile => 3,
    }
}
fn oracle_restore(raw: &[u8]) -> Option<(ReconciliationStore, usize)> {
    if raw.len() < 16 || &raw[..4] != b"HOS1" { return None; }
    let capacity = oracle_u32(raw, 4);
    let count = oracle_u32(raw, 8);
    if capacity > 512 || count > capacity || !oracle_zero(&raw[12..16])
        || raw.len() != 16 + capacity * 136 || !oracle_zero(&raw[16+count*136..]) { return None; }
    let mut store = ReconciliationStore::default();
    let mut previous: Option<Id> = None;
    for i in 0..count {
        let record = oracle_decode(&raw[16+i*136..16+(i+1)*136]).ok()?;
        let key = record.recovery_reference.as_ref().unwrap_or(&record.request_id).clone();
        if previous.as_ref().is_some_and(|old| old >= &key) { return None; }
        store.record(record).ok()?;
        previous = Some(key);
    }
    Some((store, capacity))
}
fn oracle_snapshot(store: &ReconciliationStore, capacity: usize) -> Vec<u8> {
    let mut result = b"HOS1".to_vec();
    result.extend_from_slice(&(capacity as u32).to_le_bytes());
    result.extend_from_slice(&(store.records.len() as u32).to_le_bytes());
    result.extend_from_slice(&0u32.to_le_bytes());
    for (key, value) in &store.records {
        assert_eq!(key, value.recovery_reference.as_ref().unwrap_or(&value.request_id));
        result.extend_from_slice(&oracle_encode(value));
    }
    result.resize(16 + capacity * 136, 0);
    result
}
enum OracleRequest { Record(OutcomeRecord), Get(Id), Resolve(Id, Resolution) }
fn oracle_request(raw: &[u8]) -> Result<OracleRequest, u32> {
    if raw.len() != 144 { return Err(4); }
    if raw[0] == 1 {
        if !oracle_zero(&raw[1..8]) { return Err(4); }
        return Ok(OracleRequest::Record(oracle_decode(&raw[8..])?));
    }
    if raw[0] != 2 && raw[0] != 3 { return Err(4); }
    let length = raw[2] as usize;
    if length > 64 || !oracle_zero(&raw[3..8]) || !oracle_zero(&raw[8+length..]) { return Err(4); }
    if raw[0] == 2 && raw[1] != 0 { return Err(4); }
    if raw[0] == 3 && oracle_resolution(raw[1]).is_none() { return Err(4); }
    let key = oracle_id(&raw[8..8+length])?;
    if raw[0] == 2 { Ok(OracleRequest::Get(key)) }
    else { Ok(OracleRequest::Resolve(key, oracle_resolution(raw[1]).unwrap())) }
}
pub fn oracle_transition(q: &[u8], before: &[u8], old_output: &[u8]) -> (u32, Vec<u8>, Vec<u8>) {
    let reject = |status| (status, before.to_vec(), old_output.to_vec());
    if old_output.len() != 136 { return reject(4); }
    let operation = match oracle_request(q) { Ok(op) => op, Err(status) => return reject(status) };
    let Some((mut store, capacity)) = oracle_restore(before) else { return reject(4); };
    let result: Result<Option<OutcomeRecord>, OperatorError> = match operation {
        OracleRequest::Record(record) => store.record(record).map(|_| None),
        OracleRequest::Get(key) => store.get(&key).cloned().map(Some),
        OracleRequest::Resolve(key, resolution) => store.resolve(&key, resolution).map(|_| None),
    };
    let value = match result {
        Ok(value) => value,
        Err(error) => return reject(match error {
            OperatorError::DuplicateRequest => 1, OperatorError::MissingRecord => 2,
            OperatorError::AlreadyResolved => 3,
        }),
    };
    // Atomic refusal is this bounded profile's capacity rule, evaluated only
    // after the actual original method has selected its business outcome.
    if store.records.len() > capacity { return reject(5); }
    let output = value.as_ref().map(oracle_encode).unwrap_or_else(|| vec![0u8; 136]);
    (0, oracle_snapshot(&store, capacity), output)
}
'''

MAIN = r'''
#![forbid(unsafe_code)]
extern crate self as heptabao_domain;
mod domain;
pub use domain::{DomainError, Id};
mod operator;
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
        match fields[0] {
            "create" => {
                let (status, result) = operator::oracle_create(fields[1].parse().unwrap(),
                    &unhex(fields[2]), &unhex(fields[3]), &unhex(fields[4]));
                writeln!(output, "{status}\t{}", hex(&result))?;
            }
            "action" => writeln!(output, "{}", operator::oracle_action(&unhex(fields[1])))?,
            "store" => {
                let (status, state, result) = operator::oracle_transition(
                    &unhex(fields[1]), &unhex(fields[2]), &unhex(fields[3]));
                writeln!(output, "{status}\t{}\t{}", hex(&state), hex(&result))?;
            }
            _ => panic!("unknown oracle command"),
        }
    }
    output.flush()
}
'''


class OperatorRustOracle(RustOracle):
    def __init__(self, rustc=None):
        selected = rustc or os.environ.get('HEPTABAO_RUSTC') or shutil.which('rustc')
        if selected is None:
            raise RuntimeError('Set HEPTABAO_RUSTC; unchanged original operator execution is required')
        self.rustc = Path(selected).resolve()
        self._temporary = tempfile.TemporaryDirectory(prefix='heptabao-operator-oracle-')
        work = Path(self._temporary.name)
        try:
            domain = (ROOT / 'crates/heptabao-domain/src/lib.rs').read_bytes()
            operator = (ROOT / 'crates/heptabao-operator-api/src/lib.rs').read_bytes()
            excerpt = domain[domain.index(b'pub const MAX_ID_BYTES'):
                             domain.index(b'#[derive(Clone, Eq, PartialEq)]\npub struct SecretValue')]
            (work / 'domain.rs').write_bytes(b'use std::error::Error;\nuse std::fmt;\n' + excerpt)
            (work / 'operator.rs').write_bytes(operator + ADAPTER.encode())
            (work / 'main.rs').write_text(MAIN)
            self.executable = work / 'oracle'
            self.regressions = work / 'regressions'
            compiler_hash = sha256(self.rustc.read_bytes()).hexdigest()
            version = subprocess.run([str(self.rustc), '--version'], capture_output=True,
                                     text=True, check=True, timeout=10).stdout.strip()
            for executable, flags in ((self.executable, []), (self.regressions, ['--test'])):
                compiled = subprocess.run([str(self.rustc), '--edition=2024', '-C', 'opt-level=2',
                                           '-A', 'dead_code', *flags, str(work / 'main.rs'), '-o', str(executable)],
                                          capture_output=True, text=True, timeout=60)
                if compiled.returncode:
                    raise RuntimeError('Unchanged operator Rust compilation failed: ' + compiled.stderr)
            if sha256(self.rustc.read_bytes()).hexdigest() != compiler_hash:
                raise RuntimeError('Rust compiler bytes changed during oracle compilation')
            self.identity = {'rustc': version, 'compiler_sha256': compiler_hash,
                             'source_sha256': {'domain': sha256(domain).hexdigest(), 'operator': sha256(operator).hexdigest()},
                             'domain_excerpt_sha256': sha256(excerpt).hexdigest(),
                             'adapter_sha256': sha256(ADAPTER.encode()).hexdigest(),
                             'executable_sha256': sha256(self.executable.read_bytes()).hexdigest(),
                             'regressions_sha256': sha256(self.regressions.read_bytes()).hexdigest(),
                             'business_functions_modified': False}
        except BaseException:
            self.close()
            raise


def random_record(rng, identifier, reference=None):
    return record(identifier, reference, phase=rng.randrange(2), commit=rng.randrange(3), resolution=rng.randrange(4))


class OperatorRustDifferentialTests(unittest.TestCase):
    maxDiff = 2500

    @classmethod
    def setUpClass(cls):
        cls.oracle = OperatorRustOracle()
        cls.addClassCleanup(cls.oracle.close)
        cls.native = NativeModule(SOURCES, exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)

    def compare(self, triples):
        results = []
        for start in range(0, len(triples), 32):
            batch = triples[start:start + 32]
            expected = self.oracle.batch([('store', q, state, out) for q, state, out in batch])
            actual = self.native.call_many([{'function': EXPORTS[2],
                                            'arguments': [q, bytearray(state), bytearray(out)]}
                                           for q, state, out in batch], timeout=15)
            for i, ((q, before, out), observation, reference) in enumerate(zip(batch, actual, expected), start):
                context = (i, q[:16].hex(), sha256(before).hexdigest())
                status = int(reference[0])
                expected_after, expected_out = map(bytes.fromhex, reference[1:])
                self.assertEqual(observation['abi_status'], 0, context)
                self.assertEqual(observation['result'], status, context)
                self.assertEqual(observation['arguments'][0], q, context)
                self.assertEqual(observation['arguments'][1], expected_after, context)
                self.assertEqual(observation['arguments'][2], expected_out, context)
                if status:
                    self.assertEqual(expected_after, before, context)
                    self.assertEqual(expected_out, out, context)
                results.append((status, expected_after, expected_out))
        return results

    def test_unchanged_source_binding_and_original_regressions(self):
        original = (ROOT / 'crates/heptabao-operator-api/src/lib.rs').read_bytes()
        self.assertEqual(self.oracle.identity['source_sha256']['operator'], sha256(original).hexdigest())
        self.assertFalse(self.oracle.identity['business_functions_modified'])
        completed = subprocess.run([str(self.oracle.regressions), '--test-threads=1'],
                                   capture_output=True, text=True, check=True, timeout=15)
        self.assertIn('3 passed; 0 failed', completed.stdout)
        self.assertIn('distinct_recovery_references_disambiguate_the_same_external_request_id', completed.stdout)

    def test_constructor_corpus_matches_the_three_original_constructors(self):
        rng = random.Random(0x0BA0C1)
        identifiers = [b'a', b'z' * 64, b'00000000', b'one-two_three', b'', b'Upper', b'_bad',
                       b'bad-', b'\x00', b'\xff', b'\xc3\xa9', b'x' * 65]
        cases = []
        for i in range(CORPUS_CASES['constructors']):
            kind = rng.choice((0, 1, 2, 3, 255, (1 << 32) - 1))
            identifier = rng.choice(identifiers) if i % 3 else f'req{i}'.encode()
            reference = rng.choice(identifiers + [b'']) if i % 3 else (f'ref{i}'.encode() if kind == 2 else b'')
            output = SENTINEL if i % 11 else bytes(rng.choice((0, 135, 137)))
            cases.append((kind, identifier, reference, output))
        for start in range(0, len(cases), 32):
            batch = cases[start:start + 32]
            expected = self.oracle.batch([('create', *args) for args in batch])
            actual = self.native.call_many([{'function': EXPORTS[0], 'arguments': [kind, identifier, reference, bytearray(out)]}
                                           for kind, identifier, reference, out in batch])
            for args, observed, reference in zip(batch, actual, expected):
                self.assertEqual(observed['abi_status'], 0)
                self.assertEqual(observed['result'], int(reference[0]))
                self.assertEqual(observed['arguments'][:3], list(args[:3]))
                self.assertEqual(observed['arguments'][3], bytes.fromhex(reference[1]))

    def test_full_public_state_matrix_and_action_wire_corpus(self):
        rng = random.Random(0x0BA0A1)
        values = [record('request', reference, phase=phase, commit=commit, resolution=resolution)
                  for phase, commit, resolution, reference in product(range(2), range(3), range(4), (None, 'ref'))]
        while len(values) < CORPUS_CASES['actions']:
            candidate = bytearray(random_record(rng, 'request', rng.choice((None, 'reference'))))
            if len(values) % 3:
                candidate[rng.randrange(len(candidate))] = rng.randrange(256)
            if len(values) % 17 == 0:
                candidate = candidate[:rng.randrange(136)]
            values.append(bytes(candidate))
        for start in range(0, len(values), 64):
            batch = values[start:start + 64]
            expected = self.oracle.batch([('action', value) for value in batch])
            actual = self.native.call_many([{'function': EXPORTS[1], 'arguments': [value]} for value in batch])
            for value, observed, reference in zip(batch, actual, expected):
                self.assertEqual(observed['abi_status'], 0)
                self.assertEqual(observed['result'], int(reference[0]), value.hex())
                self.assertEqual(observed['arguments'], [value])

    def test_random_original_store_transitions_match_full_state_and_output(self):
        rng = random.Random(0x0BA05A)
        cases = []
        for i in range(CORPUS_CASES['transitions']):
            count = rng.randrange(25)
            records = []
            for j in range(count):
                key = f'key{j:03d}'
                records.append(random_record(rng, f'external{j % 3}' if j % 2 else key, key if j % 2 else None))
            capacity = count + rng.randrange(4)
            before = store_wire(records, capacity=capacity)
            op = rng.choice((1, 2, 3))
            selected = rng.choice([record_key(value) for value in records] + [b'new', b'missing'])
            if op == 1:
                candidate = random_record(rng, 'external', selected) if i % 2 else random_record(rng, selected)
                q = request(1, candidate=candidate)
            else:
                q = request(op, selected, resolution=rng.randrange(1, 4) if op == 3 else 0)
            cases.append((q, before, SENTINEL))
        self.compare(cases)

    def test_stateful_record_get_resolve_traces(self):
        rng = random.Random(0x0BA07A)
        for trace in range(16):
            state = store_wire(capacity=16)
            for step in range(CORPUS_CASES['trace_steps'] // 16):
                present = [record_key(value) for value in rows(state)]
                key = rng.choice(present + [f'key{step % 19}'.encode()])
                op = rng.choice((1, 1, 2, 3, 3))
                if op == 1:
                    value = record(f'external{trace % 3}', key, phase=rng.randrange(2), commit=rng.randrange(3),
                                   resolution=rng.choice((0, 0, 0, 1, 2, 3)))
                    q = request(1, candidate=value)
                else:
                    q = request(op, key, resolution=rng.randrange(1, 4) if op == 3 else 0)
                _, state, _ = self.compare([(q, state, SENTINEL)])[0]

    def test_maximum_capacity_and_complete_reference_key_bytes(self):
        rng = random.Random(0x0BA0512)
        values = [random_record(rng, f'external{i % 4}', f'key{i:04d}') for i in range(MAX_CAPACITY)]
        state = store_wire(values, capacity=MAX_CAPACITY)
        cases = [(request(2, f'key{i:04d}'), state, SENTINEL) for i in (0, 1, 127, 255, 256, 510, 511)]
        cases.extend((request(3, f'key{i:04d}', resolution=resolution), state, SENTINEL)
                     for i, resolution in product((0, 255, 511), range(1, 4)))
        cases.extend(((request(1, candidate=values[0]), state, SENTINEL),
                      (request(1, candidate=record('new')), state, SENTINEL)))
        self.compare(cases)
        ids = [b'a' * 63 + b'0', b'a' * 63 + b'1', b'a' * 64, b'a', b'a-1', b'a0', b'a_1']
        state = store_wire(capacity=len(ids))
        for key in reversed(ids):
            _, state, _ = self.compare([(request(1, candidate=record('shared', key)), state, SENTINEL)])[0]
        self.compare([(request(2, key), state, SENTINEL) for key in ids])

    def test_wire_admission_and_atomic_errors_match_independent_rust_decoder(self):
        rng = random.Random(0x0BA0F1)
        cases = []
        valid_state = store_wire([record('a'), record('external', 'b', resolution=1)], capacity=3)
        for i in range(CORPUS_CASES['wire_admission']):
            q = bytearray(request(rng.choice((2, 3)), 'a', resolution=0))
            q[1] = rng.randrange(1, 4) if q[0] == 3 else 0
            state, output = bytearray(valid_state), bytearray(SENTINEL)
            if i % 3 == 0:
                q = bytearray(request(1, candidate=random_record(rng, 'new', 'recovery')))
            target = (q, state, output)[i % 3]
            if i % 5 == 0:
                del target[rng.randrange(len(target)):]
            elif i % 11 == 0:
                target.extend(bytes([rng.randrange(256)]))
            else:
                target[rng.randrange(len(target))] = rng.randrange(256)
            cases.append((bytes(q), bytes(state), bytes(output)))
        for offset, value in product((4, 8, 12), (512, 513, 1 << 31, (1 << 32) - 1)):
            changed = bytearray(valid_state)
            struct.pack_into('<I', changed, offset, value)
            cases.append((request(3, 'a', resolution=1), bytes(changed), SENTINEL))
        self.compare(cases)


if __name__ == '__main__':
    unittest.main()

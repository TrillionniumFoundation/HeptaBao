"""Full unchanged domain JSON Reject decoder with real Cargo.lock dependencies.

The complete json.rs file is copied byte-for-byte, including its Sensitive drop
implementation. Normal rustc compilation leaves its cfg(test) modules disabled.
This oracle invokes actual decode on every input. A test-only observer walks the
returned real serde_json::Value; official RawValue container deserialization
recovers number lexemes which Number's display can normalize. The observer is
not an alternative JSON parser or admission decision.

The serde extern is the actual pinned libserde_core.rlib, whose public serde
traits are those consumed by serde_json. No trait, Value, Number, Zeroizing or
Drop replacement is defined. This alias does not enable serde derive macros.
Only decode's Reject behavior is compared, not deserialize or LastWins.
"""
from __future__ import annotations

from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from hia.tests.server_policy_constraints_oracle import verified_dependencies as verify_json_dependencies
from hia.tests.plugin_manifest_rust_oracle import verified_dependencies as verify_zeroize_dependencies

ROOT = Path(__file__).resolve().parents[2]

MAIN = r'''
use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use serde_json::{Value, value::RawValue};
mod original;

fn blob(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u32::try_from(bytes.len()).expect("bounded observation").to_le_bytes());
    out.extend_from_slice(bytes);
}
fn observe(raw: &RawValue, value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Null => out.push(0),
        Value::Bool(false) => out.push(1),
        Value::Bool(true) => out.push(2),
        Value::Number(_) => {
            out.push(3);
            // Preserve the exact admitted source token, including -0 and E/+.
            blob(out, raw.get().trim_matches([' ', '\t', '\n', '\r']).as_bytes());
        },
        Value::String(text) => { out.push(4); blob(out, text.as_bytes()); },
        Value::Array(values) => {
            let pieces: Vec<&RawValue> = serde_json::from_str(raw.get()).expect("already admitted array");
            assert_eq!(pieces.len(), values.len());
            out.push(5); out.extend_from_slice(&(values.len() as u32).to_le_bytes());
            for (piece, value) in pieces.into_iter().zip(values) { observe(piece, value, out); }
        },
        Value::Object(values) => {
            // Reject already guaranteed decoded-key uniqueness. Actual Value
            // chooses the key/value tree; RawValue supplies only token ranges.
            let pieces: BTreeMap<String, &RawValue> = serde_json::from_str(raw.get()).expect("already admitted object");
            assert_eq!(pieces.len(), values.len());
            out.push(6); out.extend_from_slice(&(values.len() as u32).to_le_bytes());
            for (key, value) in values {
                blob(out, key.as_bytes());
                observe(pieces.get(key).expect("actual decoded key"), value, out);
            }
        },
    }
}
fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    text.as_bytes().chunks_exact(2).map(|pair| {
        let digit = |v: u8| match v { b'0'..=b'9' => v-b'0', b'a'..=b'f' => v-b'a'+10, _ => panic!("oracle transport hex") };
        digit(pair[0])*16 + digit(pair[1])
    }).collect()
}
fn main() {
    let stdout = io::stdout(); let mut output = io::BufWriter::new(stdout.lock());
    for line in io::stdin().lock().lines() {
        let bytes = unhex(&line.expect("oracle transport line"));
        match original::decode(&bytes) {
            Err(_) => writeln!(output, "E").unwrap(),
            Ok(value) => {
                let raw: &RawValue = serde_json::from_slice(&bytes).expect("already admitted raw value");
                let mut observed = Vec::new(); observe(raw, &value, &mut observed);
                write!(output, "O ").unwrap();
                for byte in observed { write!(output, "{byte:02x}").unwrap(); }
                writeln!(output).unwrap();
            },
        }
    }
}
'''


class DomainJsonRustOracle:
    def __init__(self, rustc=None, dependencies=None, zeroize_dependencies=None):
        selected = rustc or os.environ.get('HEPTABAO_RUSTC') or shutil.which('rustc')
        deps = dependencies or os.environ.get('HEPTABAO_CONSTRAINTS_RUST_DEPS')
        zeroize = zeroize_dependencies or os.environ.get('HEPTABAO_PLUGIN_MANIFEST_DEPS')
        if not selected or not deps or not zeroize:
            raise RuntimeError('Original domain JSON oracle requires HEPTABAO_RUSTC, HEPTABAO_CONSTRAINTS_RUST_DEPS and HEPTABAO_PLUGIN_MANIFEST_DEPS; build their real pinned dependencies first')
        self.rustc = Path(selected).resolve()
        self.rust_version = self._run([self.rustc, '--version']).strip()
        if not self.rust_version.startswith('rustc 1.95.0 '):
            raise RuntimeError('Domain JSON original-source oracle requires Rust 1.95.0')
        deps, json_identity = verify_json_dependencies(deps, self.rustc)
        zeroize, zeroize_identity = verify_zeroize_dependencies(zeroize, self.rustc)
        self.temporary = tempfile.TemporaryDirectory(prefix='heptabao-domain-json-rust-')
        work = Path(self.temporary.name)
        try:
            source = (ROOT/'crates/heptabao-domain/src/json.rs').read_bytes()
            (work/'original.rs').write_bytes(source)
            (work/'main.rs').write_text(MAIN)
            self.executable = work/'oracle'
            self._run([self.rustc, '--edition=2024', '-C', 'opt-level=2', '-A', 'dead_code', work/'main.rs',
                       '--extern', 'serde='+str(deps/'libserde_core.rlib'),
                       '--extern', 'serde_json='+str(deps/'libserde_json.rlib'),
                       '--extern', 'zeroize='+str(zeroize/'libzeroize.rlib'),
                       '-L', 'dependency='+str(deps), '-L', 'dependency='+str(zeroize), '-o', self.executable])
            if (work/'original.rs').read_bytes() != source:
                raise RuntimeError('Original JSON source changed during oracle compilation')
            self.identity = {
                'schema':'heptabao.domain-json-original-rust-oracle.v1', 'test_only':True,
                'rustc':self.rust_version, 'original_source':'crates/heptabao-domain/src/json.rs',
                'original_source_sha256':sha256(source).hexdigest(), 'original_source_bytes':len(source),
                'original_source_copied_in_full':True, 'original_business_functions_modified':False,
                'json_dependencies':json_identity, 'zeroize_dependencies':zeroize_identity,
                'serde_extern_alias':{'name':'serde','real_crate':'serde_core',
                    'artifact_sha256':sha256((deps/'libserde_core.rlib').read_bytes()).hexdigest(),
                    'substitute_traits':False, 'derive_macros_included':False},
                'admission_function':'original::decode', 'duplicate_policy':'Reject',
                'real_serde_json_value':True, 'raw_value_used_only_for_number_lexeme_observation':True,
                'lifecycle_equivalence_claimed':False,
                'observer_sha256':sha256(MAIN.encode()).hexdigest(),
                'executable_sha256':sha256(self.executable.read_bytes()).hexdigest(),
            }
        except BaseException:
            self.close()
            raise

    @staticmethod
    def _run(command):
        result = subprocess.run([str(v) for v in command], capture_output=True, text=True, timeout=60)
        if result.returncode:
            raise RuntimeError('Original JSON Rust compile failed: '+repr(command)+'\n'+result.stderr)
        return result.stdout

    def batch(self, wires):
        if not 1 <= len(wires) <= 4096 or any(type(v) is not bytes for v in wires):
            raise ValueError('Oracle batch requires 1..4096 byte inputs')
        result = subprocess.run([str(self.executable)], input='\n'.join(v.hex() for v in wires)+'\n',
                                capture_output=True, text=True, timeout=30)
        if result.returncode:
            raise RuntimeError('Original JSON oracle failed: '+result.stderr)
        lines = result.stdout.splitlines()
        if len(lines) != len(wires):
            raise RuntimeError('Original JSON oracle returned an incomplete batch')
        observed = []
        for line in lines:
            if line == 'E':
                observed.append(None)
            elif line.startswith('O '):
                observed.append(bytes.fromhex(line[2:]))
            else:
                raise RuntimeError('Original JSON oracle returned an invalid observation')
        return observed

    def close(self):
        self.temporary.cleanup()

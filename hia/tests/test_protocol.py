"""Native CanonicalTarget byte semantics, output, method and operation tests.

Only HIA computes the runtime result and canonical query ordering. Python packs
synthetic inputs and checks independent examples. The Rust value oracle below
copies the original value functions verbatim, excluding secret-memory Drop
implementations and unrelated HTTP framing. It does not certify zeroization.

Error numbers are the one-based ProtocolError enum: UnsupportedMethod=12,
InvalidTarget=13, AmbiguousPath=14, FragmentForbidden=15,
InvalidPercentEncoding=16, NonCanonicalPercentEncoding=17,
AmbiguousQuery=18, DuplicateQueryKey=19, UnsupportedQuery=20,
UnknownOperation=31. target_validate returns these directly, or zero.
Canonicalize/render return bytes written; matches returns 0/1; method and
operation parsing return their original zero-based enum. Those APIs encode
errors as 0x80000000 | code; buffer capacity failure is code 256. Output is
unchanged on error, and unused output tails are unchanged on success.
"""
from __future__ import annotations

from hashlib import sha256
from itertools import permutations, product
import os
from pathlib import Path
import random
import shutil
import subprocess
import tempfile
import unittest

from hia.tests.rust_oracle import RustOracle
from hia.tools.native import NativeModule

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "hia/src/protocol.hepta"
ERROR = 1 << 31
EXPORTS = ("target_validate", "target_canonicalize", "target_matches_canonical",
           "method_parse", "method_render", "classify_operation", "operation_flags")
METHODS = (b"GET", b"POST", b"PUT", b"DELETE", b"LIST")
FORBIDDEN_DECODED = set(b"/\\\x00-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")


class ProtocolNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = NativeModule(SOURCE, exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)

    def call(self, function, args):
        observation = self.native.call(function, args)
        self.assertEqual(0, observation["abi_status"])
        return observation

    def validate(self, raw, expected=0):
        result = self.call("target_validate", [raw])
        self.assertEqual([raw], result["arguments"])
        self.assertEqual(expected, result["result"], raw)

    def canonical(self, raw, expected=None, error=None, capacity=None):
        capacity = len(raw) + 11 if capacity is None else capacity
        before = b"\xA5" * capacity
        result = self.call("target_canonicalize", [raw, bytearray(before)])
        self.assertEqual(raw, result["arguments"][0])
        if error is not None:
            self.assertEqual(ERROR | error, result["result"], raw)
            self.assertEqual(before, result["arguments"][1], raw)
        else:
            expected = raw if expected is None else expected
            self.assertEqual(len(expected), result["result"], raw)
            self.assertEqual(expected + before[len(expected):], result["arguments"][1], raw)

    def matches(self, raw, candidate, expected):
        result = self.call("target_matches_canonical", [raw, candidate])
        self.assertEqual([raw, candidate], result["arguments"])
        self.assertEqual(expected, result["result"], (raw, candidate))

    def test_original_percent_and_query_regressions(self):
        self.validate(b"/v1/secret/a%2Fb", 17)
        self.validate(b"/v1/secret/a%3ab", 17)
        raw, canonical = b"/v1/secret/a?b=2&a=1", b"/v1/secret/a?a=1&b=2"
        self.canonical(raw, canonical)
        self.matches(raw, canonical, 1)
        self.matches(raw, raw, 0)
        self.validate(b"/v1/secret/a?a=1&a=2", 19)

    def test_error_precedence_matches_original_validation_order(self):
        cases = {
            b"": 13, b"relative": 13, b"/V1/x": 13, b"/v1": 13, b"/v1/": 14,
            b"bad#fragment": 15, b"/v1/x#\xff": 13, b"#" + b"x" * 2048: 13,
            b"/v1/%GG//": 14, b"/v1/%GG/\\": 14, b"/v1/%GG/\x00": 14,
            b"/v1/%GG/..": 16, b"/v1/../%GG": 14, b"/v1/%GG/": 16,
            b"/v1/a/?bad": 14, b"/v1/a?": 18, b"/v1/a?&a=1": 18,
            b"/v1/a?a=1&": 18, b"/v1/a?%GG": 18, b"/v1/a?=bad%GG": 18,
            b"/v1/a?%GG=x": 16, b"/v1/a?a=%GG": 16, b"/v1/a?a=%fG": 16,
            b"/v1/a?a=%a0": 17, b"/v1/a?a=1&a=%GG": 16,
            b"/v1/a?a=1&a=2&z=%GG": 19, b"/v1/a?b=1&a=%GG&b=2": 16,
            b"/v1/a?b=1&b=2&a=%GG": 19, b"/v1/%GG?x=#": 15,
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.validate(raw, expected)
                self.canonical(raw, error=expected)
                self.matches(raw, b"", ERROR | expected)

    def test_all_encoded_byte_values_in_path_name_and_value(self):
        for decoded in range(256):
            encoded = f"%{decoded:02X}".encode()
            expected = 17 if decoded in FORBIDDEN_DECODED else 0
            for raw in (b"/v1/x" + encoded, b"/v1/x?" + encoded + b"=v", b"/v1/x?a=" + encoded):
                with self.subTest(decoded=decoded, raw=raw):
                    self.validate(raw, expected)
                    self.canonical(raw, error=expected if expected else None)
        # Encoded bytes are preserved, not UTF-8-decoded or interpreted as
        # literal controls. The original parser accepts these exact spellings.
        for value in (b"%01", b"%09", b"%20", b"%23", b"%25", b"%26", b"%3D", b"%3F", b"%7F", b"%80", b"%FF"):
            self.canonical(b"/v1/x?a=" + value)

    def test_hex_case_and_invalid_digit_priority(self):
        for decoded in range(256):
            encoded = f"%{decoded:02x}".encode()
            lower = any(97 <= byte <= 102 for byte in encoded)
            expected = 17 if lower or decoded in FORBIDDEN_DECODED else 0
            self.validate(b"/v1/x?a=" + encoded, expected)
        for invalid in (b"%", b"%0", b"%GG", b"%0G", b"%G0", b"%aG", b"%Ga", b"%a!"):
            for raw in (b"/v1/" + invalid, b"/v1/x?" + invalid + b"=x", b"/v1/x?a=" + invalid):
                self.validate(raw, 16)

    def test_literal_bytes_use_distinct_path_rules(self):
        for byte in range(256):
            raw = b"/v1/x" + bytes([byte]) + b"y"
            expected = (13 if byte > 127 else 15 if byte == 35 else 18 if byte == 63
                        else 14 if byte in (0, 92) else 16 if byte == 37
                        else 13 if byte <= 32 or byte == 127 else 0)
            self.validate(raw, expected)
        for raw in (b"/v1/...", b"/v1/.a/a./..a/a..", b"/v1/!$&'()*+,;=:@[]{}|~",
                    b"/v1/x?a=\\", b"/v1/x?a=x=y?z", b"/v1/x?a=", b"/v1/x??=v"):
            self.canonical(raw)

    def test_lexicographic_order_uses_raw_key_bytes_without_decoding(self):
        pairs = [(key, b"x=y?z") for key in (b"z", b"Z", b"_", b"a", b"a0", b"a-1",
                                              b"%3A", b":", b"+", b"?", b"[", b"]", b"{", b"}")]
        raw = b"/v1/x?" + b"&".join(k + b"=" + v for k, v in pairs)
        expected = b"/v1/x?" + b"&".join(k + b"=" + v for k, v in sorted(pairs))
        self.canonical(raw, expected)
        self.matches(raw, expected, 1)
        self.matches(raw, raw, 0)
        for permutation in permutations(((b"a", b"1"), (b"a0", b""), (b"b", b"2"), (b"z", b"%FF"))):
            raw = b"/v1/x?" + b"&".join(k + b"=" + v for k, v in permutation)
            expected = b"/v1/x?a=1&a0=&b=2&z=%FF"
            self.canonical(raw, expected)

    def test_matches_requires_exact_canonical_candidate(self):
        raw = b"/v1/x?z=2&a=1"
        correct = b"/v1/x?a=1&z=2"
        self.matches(raw, correct, 1)
        for candidate in (raw, correct[:-1], correct + b"&", correct + b"x", b"/v1/x?A=1&z=2",
                          b"/v1/x?a=2&z=2", b"/v1/y?a=1&z=2", b"\xff" * len(raw), b""):
            self.matches(raw, candidate, 0)
        self.matches(b"/v1/x", b"/v1/x", 1)
        self.matches(b"/v1/x", b"/v1/x?", 0)

    def test_output_capacity_errors_and_complete_2048_byte_bound(self):
        raw = b"/v1/x?z=2&a=1"
        for capacity in range(len(raw)):
            self.canonical(raw, error=256, capacity=capacity)
        self.canonical(raw, b"/v1/x?a=1&z=2", capacity=len(raw))
        self.canonical(b"/v1/%GG", error=16, capacity=0)
        for raw in (b"/v1/" + b"a" * 2044, b"/v1/x?a=" + b"a" * 2040):
            self.assertEqual(2048, len(raw))
            self.canonical(raw)
            self.matches(raw, raw, 1)
            self.validate(raw + b"a", 13)

    def test_dense_query_at_full_target_limit(self):
        alphabet = b"0123456789abcdefghijklmnopqrstuvwxyz"
        pairs = [(bytes([alphabet[i // 36], alphabet[i % 36]]), b"") for i in range(510)]
        pairs[-1] = (pairs[-1][0], b"xyz")
        raw = b"/v1/x?" + b"&".join(k + b"=" + v for k, v in reversed(pairs))
        canonical = b"/v1/x?" + b"&".join(k + b"=" + v for k, v in pairs)
        self.assertEqual(2048, len(raw))
        self.canonical(raw, canonical)
        self.matches(raw, canonical, 1)

    def test_seeded_queries_match_independent_byte_sort(self):
        rng = random.Random(0xBA0F1234)
        for case in range(300):
            pairs = [(f"key{index}".encode(), rng.choice((b"", b"v", b"%FF", b"%3F", b"x=y?z")))
                     for index in range(rng.randrange(1, 18))]
            rng.shuffle(pairs)
            raw = b"/v1/secret/a?" + b"&".join(k + b"=" + v for k, v in pairs)
            canonical = b"/v1/secret/a?" + b"&".join(k + b"=" + v for k, v in sorted(pairs))
            with self.subTest(case=case):
                self.canonical(raw, canonical)
                self.matches(raw, canonical, 1)

    def test_method_parse_render_and_output_atomicity(self):
        for code, method in enumerate(METHODS):
            self.assertEqual(code, self.call("method_parse", [method])["result"])
            for capacity in range(len(method) + 3):
                before = b"\xA5" * capacity
                observation = self.call("method_render", [code, bytearray(before)])
                expected = ERROR | 256 if capacity < len(method) else len(method)
                self.assertEqual(expected, observation["result"])
                self.assertEqual(before if capacity < len(method) else method + before[len(method):],
                                 observation["arguments"][1])
        for raw in (b"", b"HEAD", b"PATCH", b"get", b"Get", b"GET ", b" GET", b"GET\x00", b"\xff"):
            self.assertEqual(ERROR | 12, self.call("method_parse", [raw])["result"])
        for code in (5, 6, 255):
            result = self.call("method_render", [code, bytearray(b"keep")])
            self.assertEqual(ERROR | 12, result["result"])
            self.assertEqual(b"keep", result["arguments"][1])

    def test_all_operation_methods_queries_and_flags(self):
        paths = {b"/v1/sys/health": {0: 0}, b"/v1/sys/init": {1: 1, 2: 1},
                 b"/v1/sys/seal-status": {0: 2}, b"/v1/sys/seal": {1: 3, 2: 3},
                 b"/v1/sys/unseal": {1: 4, 2: 4}, b"/v1/secret/a": {0: 5, 1: 6, 2: 6, 4: 7, 3: 8},
                 b"/v1/secret/a%FF": {0: 5, 1: 6, 2: 6, 4: 7, 3: 8}, b"/v1/secret": {},
                 b"/v1/secrets/a": {}, b"/v1/other": {}}
        for path, methods in paths.items():
            for method in range(5):
                self.assertEqual(methods.get(method, ERROR | 31),
                                 self.call("classify_operation", [method, path])["result"])
                self.assertEqual(ERROR | 20, self.call("classify_operation", [method, path + b"?a=1"])["result"])
        self.assertEqual(ERROR | 18, self.call("classify_operation", [0, b"/v1/sys/health?"])["result"])
        self.assertEqual(ERROR | 12, self.call("classify_operation", [255, b""])["result"])
        for operation in range(256):
            expected = ((int(operation in (1, 3, 4, 6, 8)))
                        | (4 if operation in (0, 1, 2, 4) else 2)) if operation <= 8 else ERROR | 31
            self.assertEqual(expected, self.call("operation_flags", [operation])["result"])


PROTOCOL_ADAPTER = r'''
fn oracle_target(raw: &[u8]) -> Result<CanonicalTarget, u32> {
    let text = std::str::from_utf8(raw).map_err(|_| 13u32)?;
    CanonicalTarget::parse(text).map_err(|error| error as u32 + 1)
}
fn oracle_method(code: u8) -> Option<Method> {
    [Method::Get, Method::Post, Method::Put, Method::Delete, Method::List].get(code as usize).copied()
}
pub fn oracle_validate(raw: &[u8]) -> u32 {
    oracle_target(raw).map(|_| 0).unwrap_or_else(|code| code)
}
pub fn oracle_canonical(raw: &[u8], before: &[u8]) -> (u32, Vec<u8>) {
    let target = match oracle_target(raw) {
        Ok(target) => target,
        Err(code) => return (0x8000_0000 | code, before.to_vec()),
    };
    let canonical = target.canonical_string();
    if before.len() < canonical.len() { return (0x8000_0100, before.to_vec()); }
    let mut output = before.to_vec();
    output[..canonical.len()].copy_from_slice(canonical.as_bytes());
    (canonical.len() as u32, output)
}
pub fn oracle_matches(raw: &[u8], candidate: &[u8]) -> u32 {
    match oracle_target(raw) {
        Err(code) => 0x8000_0000 | code,
        Ok(target) => u32::from(std::str::from_utf8(candidate).ok()
            .is_some_and(|text| target.matches_canonical(text))),
    }
}
pub fn oracle_parse_method(raw: &[u8]) -> u32 {
    let Some(method) = std::str::from_utf8(raw).ok().and_then(|text| Method::parse(text).ok())
        else { return 0x8000_000c; };
    method as u32
}
pub fn oracle_render_method(code: u8, before: &[u8]) -> (u32, Vec<u8>) {
    let Some(method) = oracle_method(code) else { return (0x8000_000c, before.to_vec()); };
    let raw = method.as_str().as_bytes();
    if before.len() < raw.len() { return (0x8000_0100, before.to_vec()); }
    let mut output = before.to_vec();
    output[..raw.len()].copy_from_slice(raw);
    (raw.len() as u32, output)
}
pub fn oracle_classify(code: u8, raw: &[u8]) -> u32 {
    let Some(method) = oracle_method(code) else { return 0x8000_000c; };
    let target = match oracle_target(raw) {
        Ok(target) => target,
        Err(code) => return 0x8000_0000 | code,
    };
    classify_operation(method, &target).map(|operation| operation as u32)
        .unwrap_or_else(|error| 0x8000_0000 | (error as u32 + 1))
}
pub fn oracle_flags(code: u8) -> u32 {
    let operations = [Operation::SysHealth, Operation::SysInit, Operation::SysSealStatus,
        Operation::SysSeal, Operation::SysUnseal, Operation::KvRead, Operation::KvWrite,
        Operation::KvList, Operation::KvDelete];
    let Some(operation) = operations.get(code as usize) else { return 0x8000_001f; };
    u32::from(operation.mutates()) | (u32::from(operation.requires_authentication()) << 1)
        | (u32::from(operation.allowed_while_sealed()) << 2)
}
'''

PROTOCOL_MAIN = r'''
#![forbid(unsafe_code)]
mod protocol;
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
            "validate" => writeln!(output, "{}", protocol::oracle_validate(&unhex(fields[1])))?,
            "canonical" => {
                let (status, after) = protocol::oracle_canonical(&unhex(fields[1]), &unhex(fields[2]));
                writeln!(output, "{status}\t{}", hex(&after))?;
            }
            "matches" => writeln!(output, "{}", protocol::oracle_matches(&unhex(fields[1]), &unhex(fields[2])))?,
            "method" => writeln!(output, "{}", protocol::oracle_parse_method(&unhex(fields[1])))?,
            "render" => {
                let (status, after) = protocol::oracle_render_method(fields[1].parse().expect("u8 method"), &unhex(fields[2]));
                writeln!(output, "{status}\t{}", hex(&after))?;
            }
            "classify" => writeln!(output, "{}", protocol::oracle_classify(fields[1].parse().expect("u8 method"), &unhex(fields[2])))?,
            "flags" => writeln!(output, "{}", protocol::oracle_flags(fields[1].parse().expect("u8 operation")))?,
            _ => panic!("unknown oracle command"),
        }
    }
    output.flush()
}
'''


class ProtocolValueRustOracle(RustOracle):
    """Compile exact value-function excerpts; secret Drop behavior is excluded."""

    def __init__(self, rustc=None):
        selected = rustc or os.environ.get("HEPTABAO_RUSTC") or shutil.which("rustc")
        if selected is None:
            raise RuntimeError("Set HEPTABAO_RUSTC; actual Rust differential execution is required")
        self.rustc = Path(selected).resolve()
        self._temporary = tempfile.TemporaryDirectory(prefix="heptabao-protocol-rust-")
        work = Path(self._temporary.name)
        try:
            raw = (ROOT / "crates/heptabao-protocol/src/lib.rs").read_bytes()
            def span(start, end):
                first = raw.index(start)
                return raw[first:raw.index(end, first)]
            error_start = raw.rfind(b"#[derive(", 0, raw.index(b"pub enum ProtocolError"))
            error_end = raw.index(b"impl Error for ProtocolError {}") + len(b"impl Error for ProtocolError {}")
            excerpts = {
                "limit": span(b"pub const MAX_TARGET_BYTES", b"\n"),
                "method_operation": span(b"#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub enum Method", b"fn zeroize_string"),
                "query_container": span(b"#[derive(Default)]\nstruct SensitiveQueryMap", b"impl Drop for SensitiveQueryMap"),
                "target_type": span(b"#[derive(Eq, PartialEq)]\npub struct CanonicalTarget", b"impl Drop for CanonicalTarget"),
                "target_functions": span(b"impl CanonicalTarget {", b"#[derive(Eq, PartialEq)]\npub struct HeaderMap"),
                "classification": span(b"pub fn classify_operation(", b"/// Nanoseconds"),
                "errors": raw[error_start:error_end],
            }
            module = (b"use std::collections::BTreeMap;\nuse std::error::Error;\nuse std::fmt;\n"
                      + b"\n".join(excerpts.values()) + PROTOCOL_ADAPTER.encode())
            (work / "protocol.rs").write_bytes(module)
            (work / "main.rs").write_text(PROTOCOL_MAIN)
            self.executable = work / "oracle"
            version = subprocess.run([str(self.rustc), "--version"], capture_output=True,
                                     text=True, check=True, timeout=10).stdout.strip()
            compiled = subprocess.run([str(self.rustc), "--edition=2024", "-C", "opt-level=2",
                                       "-A", "dead_code", str(work / "main.rs"), "-o", str(self.executable)],
                                      capture_output=True, text=True, timeout=60)
            if compiled.returncode:
                raise RuntimeError("Original Rust protocol-value oracle compilation failed: " + compiled.stderr)
            self.identity = {"rustc": version, "source_sha256": sha256(raw).hexdigest(),
                             "excerpt_sha256": {name: sha256(value).hexdigest() for name, value in excerpts.items()},
                             "executable_sha256": sha256(self.executable.read_bytes()).hexdigest(),
                             "business_functions_modified": False,
                             "excluded_behaviors": ["secret-memory Drop/zeroization", "HTTP framing", "request deadlines"]}
        except BaseException:
            self.close()
            raise


CORPUS_CASES = {"protocol_targets": 4096, "protocol_classification": 1024,
                "protocol_methods": 512, "protocol_method_render": 256,
                "protocol_operation_flags": 256}


class ProtocolRustDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.oracle = ProtocolValueRustOracle()
        cls.addClassCleanup(cls.oracle.close)
        cls.native = NativeModule(SOURCE, exports=EXPORTS)
        cls.addClassCleanup(cls.native.close)

    def compare(self, cases, commands, output_index=None):
        reference = self.oracle.batch(commands)
        for start in range(0, len(cases), 128):
            observations = self.native.call_many(cases[start:start+128])
            for index, (observed, expected) in enumerate(zip(observations, reference[start:start+128]), start):
                self.assertEqual(0, observed["abi_status"], index)
                self.assertEqual(int(expected[0]), observed["result"], (index, cases[index]))
                if output_index is not None:
                    self.assertEqual(bytes.fromhex(expected[1]), observed["arguments"][output_index],
                                     (index, cases[index]))
        return reference

    def test_4096_targets_validate_canonicalize_and_match_original_rust(self):
        rng = random.Random(0xBA0F2026)
        corpus = [b"", b"/", b"/v1/", b"/v1/x", b"/v1/x?a=", b"/v1/x?a=b?c=d",
                  b"/v1/%GG/..", b"/v1/../%GG", b"/v1/%GG//", b"/v1/%GG/",
                  b"/v1/x?a=1&a=%GG", b"/v1/x?a=1&a=2&b=%GG", b"/v1/x?%aG=x",
                  b"/v1/x?%3A=x&:=y", b"/v1/x#\xff", "/v1/用户".encode(),
                  b"/v1/x?z=2&a=1", b"/v1/x?x==", b"/v1/x?a=%01", b"/v1/x?a=%FF"]
        corpus.extend(b"/v1/x" + bytes([byte]) + b"y" for byte in range(256))
        corpus.extend(b"/v1/x?a=" + f"%{byte:02X}".encode() for byte in range(256))
        while len(corpus) < CORPUS_CASES["protocol_targets"]:
            index = len(corpus)
            mode = index % 8
            if mode == 0:
                raw = b"/v1/" + bytes(rng.randrange(256) for _ in range(rng.randrange(30)))
            elif mode == 1:
                pairs = [(f"k{i}".encode(), rng.choice((b"", b"v", b"%20", b"%FF", b"x=y?z")))
                         for i in range(rng.randrange(1, 12))]
                rng.shuffle(pairs)
                raw = b"/v1/secret/a?" + b"&".join(k + b"=" + v for k, v in pairs)
            elif mode == 2:
                values = [rng.choice((b"1", b"%GG", b"%a0", b"%20", b"")) for _ in range(3)]
                raw = b"/v1/x?a=" + values[0] + b"&a=" + values[1] + b"&b=" + values[2]
            elif mode == 3:
                mutated = bytearray(rng.choice((b"/v1/sys/health", b"/v1/x?b=2&a=1", b"/v1/x?a=%3F")))
                mutated[rng.randrange(len(mutated))] = rng.randrange(256)
                raw = bytes(mutated)
            elif mode == 4:
                raw = rng.choice((b"/v1/%GG/..", b"/v1/../%GG", b"/v1/%GG//", b"/v1/%GG/\\",
                                  b"/v1/%GG/\x00", b"wrong#fragment", b"/v1/x?", b"/v1/x?a=1&"))
            elif mode == 5:
                raw = b"/v1/x?a=%" + bytes(rng.choice(b"0123456789ABCDEFabcdefG!") for _ in range(2))
            elif mode == 6:
                total = rng.choice((2047, 2048, 2049))
                raw = b"/v1/" + b"a" * (total - 4)
            else:
                raw = b"/v1/x?" + bytes(rng.choice(b"abcXYZ0123=&?%+;:") for _ in range(rng.randrange(40)))
            corpus.append(raw)
        self.compare([{"function": "target_validate", "arguments": [raw]} for raw in corpus],
                     [("validate", raw) for raw in corpus])
        capacities = [max(0, len(raw) + rng.choice((-1, 0, 7))) for raw in corpus]
        outputs = [bytes([index % 256]) * capacity for index, capacity in enumerate(capacities)]
        reference = self.compare(
            [{"function": "target_canonicalize", "arguments": [raw, output]}
             for raw, output in zip(corpus, outputs)],
            [("canonical", raw, output) for raw, output in zip(corpus, outputs)], output_index=1)
        candidates = []
        for index, (raw, result) in enumerate(zip(corpus, reference)):
            status = int(result[0])
            candidate = bytes.fromhex(result[1])[:status] if status < ERROR else raw
            if index % 4 == 0:
                candidate = candidate[:-1]
            elif index % 4 == 1:
                candidate += b"&"
            elif index % 4 == 2:
                candidate = raw
            candidates.append(candidate)
        self.compare([{"function": "target_matches_canonical", "arguments": [raw, candidate]}
                      for raw, candidate in zip(corpus, candidates)],
                     [("matches", raw, candidate) for raw, candidate in zip(corpus, candidates)])

    def test_methods_render_classification_and_flags_match_original_rust(self):
        rng = random.Random(0xBA0F2027)
        methods = list(METHODS) + [b"", b"HEAD", b"PATCH", b"get", b"GET\x00", b"\xff"]
        while len(methods) < CORPUS_CASES["protocol_methods"]:
            methods.append(bytes(rng.choice(b"GETPOSTUDLIA \x00\xff") for _ in range(rng.randrange(8))))
        self.compare([{"function": "method_parse", "arguments": [raw]} for raw in methods],
                     [("method", raw) for raw in methods])
        render = [(code, b"\xA5" * (code % 10)) for code in range(CORPUS_CASES["protocol_method_render"])]
        self.compare([{"function": "method_render", "arguments": [code, output]} for code, output in render],
                     [("render", code, output) for code, output in render], output_index=1)
        paths = [b"/v1/sys/health", b"/v1/sys/init", b"/v1/sys/seal-status", b"/v1/sys/seal",
                 b"/v1/sys/unseal", b"/v1/secret/x", b"/v1/secret", b"/v1/secret/", b"/v1/other",
                 b"/v1/secret/x%FF", b"/v1/secret/x%2F", b"/v1/%GG"]
        requests = [(rng.choice((0, 1, 2, 3, 4, 5, 255)), rng.choice(paths)
                     + rng.choice((b"", b"", b"?a=1", b"?", b"?a=1&a=2")))
                    for _ in range(CORPUS_CASES["protocol_classification"])]
        self.compare([{"function": "classify_operation", "arguments": [method, raw]}
                      for method, raw in requests], [("classify", method, raw) for method, raw in requests])
        self.compare([{"function": "operation_flags", "arguments": [code]} for code in range(256)],
                     [("flags", code) for code in range(256)])


if __name__ == "__main__":
    unittest.main()

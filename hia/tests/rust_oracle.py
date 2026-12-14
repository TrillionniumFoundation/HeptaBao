"""Compile unchanged Rust implementations as an independent migration oracle.

The domain excerpt is copied byte-for-byte from MAX_ID_BYTES through Tick.
Lease, token, retention and policy modules are copied in full. Appended adapters
only materialize/observe records and dispatch actual store/coordinator methods;
they do not reproduce transition logic. Packet adapters are test-only.
"""
from __future__ import annotations

from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]

LEASE_ADAPTER = r'''

pub fn oracle_transition(request: &[u8], before: &[u8]) -> (u32, Vec<u8>) {
    if request.len() != 32 || before.len() != 32
        || !(1..=5).contains(&request[0]) || request[1] > 1
        || request[2..8].iter().any(|v| *v != 0)
        || before[0] > 1 || before[1] > 2 || before[2] > 1
        || before[3..8].iter().any(|v| *v != 0)
        || (before[0] == 0 && before.iter().any(|v| *v != 0))
        || (before[0] == 1 && crate::word(before, 24) == 0) {
        return (7, before.to_vec());
    }
    let id = Id::parse("oracle_lease").expect("fixed valid identifier");
    let owner = Id::parse("oracle_owner").expect("fixed valid identifier");
    let scope = CanonicalPath::parse("/oracle/lease").expect("fixed valid path");
    let mut store = LeaseStore::default();
    if before[0] == 1 {
        store.leases.insert(id.clone(), LeaseRecord {
            id: id.clone(), owner_entity: owner.clone(), scope: scope.clone(),
            kind: LeaseKind::Secret,
            state: match before[1] { 0 => LeaseState::Active, 1 => LeaseState::Revoked,
                                    2 => LeaseState::Expired, _ => unreachable!() },
            issued_at: Tick::new(crate::word(before, 8)),
            expires_at: Tick::new(crate::word(before, 16)), renewable: before[2] == 1,
            generation: crate::word(before, 24),
        });
    }
    let now = Tick::new(crate::word(request, 8));
    let ttl = crate::word(request, 16);
    let result = match request[0] {
        1 => store.issue(LeaseIssue { id: id.clone(), owner_entity: owner, scope,
            kind: LeaseKind::Secret, issued_at: now, ttl, renewable: request[1] == 1 }).map(|_| ()),
        2 => store.validate(&id, now).map(|_| ()),
        3 => store.renew(&id, now, ttl).map(|_| ()),
        4 => store.renew_bounded(&id, now, ttl, crate::word(request, 24)).map(|_| ()),
        5 => store.revoke(&id),
        _ => unreachable!(),
    };
    let status = match result { Ok(()) => 0, Err(error) => error as u32 + 1 };
    let mut after = vec![0u8; 32];
    if let Some(record) = store.leases.get(&id) {
        after[0] = 1;
        after[1] = match record.state {
            LeaseState::Active => 0, LeaseState::Revoked => 1, LeaseState::Expired => 2,
        };
        after[2] = u8::from(record.renewable);
        after[8..16].copy_from_slice(&record.issued_at.as_u64().to_le_bytes());
        after[16..24].copy_from_slice(&record.expires_at.as_u64().to_le_bytes());
        after[24..32].copy_from_slice(&record.generation.to_le_bytes());
    }
    (status, after)
}
'''

TOKEN_ADAPTER = r'''

pub fn oracle_transition(request: &[u8], before: &[u8]) -> (u32, Vec<u8>) {
    if request.len() != 32 || before.len() != 40
        || !(1..=4).contains(&request[0]) || request[1] > 1
        || request[2..8].iter().any(|v| *v != 0)
        || request[24..32].iter().any(|v| *v != 0)
        || before[0] > 1 || before[1] > 1 || before[2] > 1
        || before[3..8].iter().any(|v| *v != 0)
        || (before[0] == 0 && before.iter().any(|v| *v != 0))
        || (before[0] == 1 && crate::word(before, 24) == 0)
        || (before[1] == 0 && crate::word(before, 32) != 0) {
        return (7, before.to_vec());
    }
    let id = TokenId::parse("oracle_token").expect("fixed valid token identifier");
    let owner = Id::parse("oracle_owner").expect("fixed valid identifier");
    let policies = BTreeSet::from([Id::parse("reader").expect("fixed valid identifier")]);
    let mut store = TokenStore::default();
    if before[0] == 1 {
        store.tokens.insert(id.clone(), TokenRecord {
            entity_id: owner.clone(), policy_ids: policies.clone(),
            issued_at: Tick::new(crate::word(before, 8)),
            expires_at: Tick::new(crate::word(before, 16)), renewable: before[2] == 1,
            revoked_at: (before[1] == 1).then(|| Tick::new(crate::word(before, 32))),
            generation: crate::word(before, 24),
        });
    }
    let now = Tick::new(crate::word(request, 8));
    let ttl = crate::word(request, 16);
    let result = match request[0] {
        1 => store.issue(id.clone(), owner, policies, now, ttl, request[1] == 1).map(|_| ()),
        2 => store.validate(&id, now).map(|_| ()),
        3 => store.renew(&id, now, ttl).map(|_| ()),
        4 => store.revoke(&id, now),
        _ => unreachable!(),
    };
    let status = match result { Ok(()) => 0, Err(error) => error as u32 + 1 };
    let mut after = vec![0u8; 40];
    if let Some(record) = store.tokens.get(&id) {
        after[0] = 1;
        after[1] = u8::from(record.revoked_at.is_some());
        after[2] = u8::from(record.renewable);
        after[8..16].copy_from_slice(&record.issued_at.as_u64().to_le_bytes());
        after[16..24].copy_from_slice(&record.expires_at.as_u64().to_le_bytes());
        after[24..32].copy_from_slice(&record.generation.to_le_bytes());
        if let Some(tick) = record.revoked_at {
            after[32..40].copy_from_slice(&tick.as_u64().to_le_bytes());
        }
    }
    (status, after)
}
'''

RETENTION_ADAPTER = r'''

fn oracle_policy_value(input: &[u8]) -> Option<RetentionPolicy> {
    if input.len() != 32 { return None; }
    Some(RetentionPolicy {
        max_secret_versions: crate::word(input, 0) as usize,
        max_audit_events: crate::word(input, 8) as usize,
        backup_interval_ticks: crate::word(input, 16),
        restore_drill_interval_ticks: crate::word(input, 24),
    })
}
pub fn oracle_policy(input: &[u8]) -> u32 {
    match oracle_policy_value(input) {
        Some(policy) => match policy.validate() { Ok(()) => 0, Err(error) => error as u32 + 1 },
        None => 5,
    }
}
pub fn oracle_prune(input: &[u8], current: usize, output: &[u8]) -> (u32, Vec<u8>) {
    let Some(policy) = oracle_policy_value(input) else { return (5, output.to_vec()); };
    if output.len() != 8 { return (5, output.to_vec()); }
    (0, (policy.versions_to_prune(current) as u64).to_le_bytes().to_vec())
}
pub fn oracle_transition(request: &[u8], before: &[u8]) -> (u32, Vec<u8>) {
    if request.len() != 64 || before.len() != 80
        || !(1..=4).contains(&request[0])
        || request[1..8].iter().any(|v| *v != 0)
        || request[24..32].iter().any(|v| *v != 0)
        || before[0] > 4 || before[1] > 1 || before[2] > 1 || before[3] > 1
        || before[4..8].iter().any(|v| *v != 0)
        || (before[1] == 0 && crate::word(before, 16) != 0)
        || (before[2] == 0 && crate::word(before, 24) != 0)
        || (before[3] == 0 && before[32..80].iter().any(|v| *v != 0)) {
        return (5, before.to_vec());
    }
    let mut coordinator = BackupCoordinator {
        state: match before[0] {
            0 => BackupState::Idle, 1 => BackupState::Snapshotting,
            2 => BackupState::Sealed, 3 => BackupState::Verified,
            4 => BackupState::Failed, _ => unreachable!(),
        },
        generation: crate::word(before, 8),
        in_progress_generation: (before[1] == 1).then(|| crate::word(before, 16)),
        started_at: (before[2] == 1).then(|| Tick::new(crate::word(before, 24))),
        receipt: (before[3] == 1).then(|| BackupReceipt {
            source_generation: crate::word(before, 32),
            started_at: Tick::new(crate::word(before, 40)),
            digest: before[48..80].try_into().expect("checked receipt extent"),
        }),
    };
    let digest = request[32..64].try_into().expect("checked digest extent");
    let result = match request[0] {
        1 => coordinator.begin(crate::word(request, 8), Tick::new(crate::word(request, 16))),
        2 => coordinator.seal(digest).map(|_| ()),
        3 => coordinator.verify(digest),
        4 => coordinator.fail(),
        _ => unreachable!(),
    };
    let status = match result { Ok(()) => 0, Err(error) => error as u32 + 1 };
    let mut after = vec![0u8; 80];
    after[0] = match coordinator.state {
        BackupState::Idle => 0, BackupState::Snapshotting => 1, BackupState::Sealed => 2,
        BackupState::Verified => 3, BackupState::Failed => 4,
    };
    after[8..16].copy_from_slice(&coordinator.generation.to_le_bytes());
    if let Some(generation) = coordinator.in_progress_generation {
        after[1] = 1;
        after[16..24].copy_from_slice(&generation.to_le_bytes());
    }
    if let Some(tick) = coordinator.started_at {
        after[2] = 1;
        after[24..32].copy_from_slice(&tick.as_u64().to_le_bytes());
    }
    if let Some(receipt) = coordinator.receipt {
        after[3] = 1;
        after[32..40].copy_from_slice(&receipt.source_generation.to_le_bytes());
        after[40..48].copy_from_slice(&receipt.started_at.as_u64().to_le_bytes());
        after[48..80].copy_from_slice(&receipt.digest);
    }
    (status, after)
}
'''

MAIN = r'''
#![forbid(unsafe_code)]
extern crate self as heptabao_domain;
mod domain;
mod lease;
mod policy;
mod token;
mod retention;
pub use domain::{CanonicalPath, DomainError, Id, Tick};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Write};

fn word(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset+8].try_into().expect("checked record extent"))
}
fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len() % 2 == 0);
    text.as_bytes().chunks_exact(2).map(|pair| {
        u8::from_str_radix(std::str::from_utf8(pair).expect("hex ASCII"), 16).expect("hex byte")
    }).collect()
}
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(bytes.len() * 2);
    for value in bytes { write!(&mut text, "{value:02x}").expect("String write"); }
    text
}
fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).expect("Rust String oracle requires valid UTF-8")
}
fn code(error: DomainError) -> u32 { error as u32 + 1 }
fn parsed_pair(path: &[u8], prefix: &[u8]) -> Result<(CanonicalPath, CanonicalPath), u32> {
    let path = CanonicalPath::parse(text(path)).map_err(|e| 0x8000_0000 | code(e))?;
    let prefix = CanonicalPath::parse(text(prefix)).map_err(|e| 0x8000_0000 | code(e))?;
    Ok((path, prefix))
}
fn capability(number: u8) -> Option<policy::Capability> {
    use policy::Capability::*;
    [Create, Read, Update, Delete, List, Sudo].get(number as usize).copied()
}
fn u32le(data: &[u8], position: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(position..position+4)?.try_into().ok()?))
}
fn assignment_set(data: &[u8]) -> Option<BTreeSet<Id>> {
    if data.get(..4)? != b"HBA1" { return None; }
    let count = u32le(data, 4)? as usize;
    if count > 256 { return None; }
    let mut position = 8usize;
    let mut assigned = BTreeSet::new();
    for _ in 0..count {
        let length = *data.get(position)? as usize;
        position += 1;
        let id = std::str::from_utf8(data.get(position..position+length)?).ok()?;
        assigned.insert(Id::parse(id).ok()?);
        position += length;
    }
    (position == data.len()).then_some(assigned)
}
fn policy_store(data: &[u8]) -> Option<policy::PolicyStore> {
    if data.get(..4)? != b"HBP1" { return None; }
    let count = u32le(data, 4)? as usize;
    if count > 4096 { return None; }
    let mut position = 8usize;
    let mut grouped: BTreeMap<Id, Vec<policy::PolicyRule>> = BTreeMap::new();
    for _ in 0..count {
        let id_len = *data.get(position)? as usize;
        let mask = *data.get(position + 1)?;
        let path_len = u16::from_le_bytes(data.get(position+2..position+4)?.try_into().ok()?) as usize;
        position += 4;
        if mask == 0 || mask > 63 { return None; }
        let id = Id::parse(std::str::from_utf8(data.get(position..position+id_len)?).ok()?).ok()?;
        position += id_len;
        let prefix = CanonicalPath::parse(std::str::from_utf8(data.get(position..position+path_len)?).ok()?).ok()?;
        position += path_len;
        let caps = (0..6).filter(|bit| mask & (1 << bit) != 0)
            .map(|bit| capability(bit).expect("valid bit")).collect();
        grouped.entry(id).or_default().push(policy::PolicyRule::new(prefix, caps).ok()?);
    }
    if position != data.len() { return None; }
    let mut store = policy::PolicyStore::default();
    for (id, rules) in grouped { store.insert(policy::Policy::new(id, rules).ok()?).ok()?; }
    Some(store)
}
fn authorize(table: &[u8], assignments: &[u8], raw_path: &[u8], cap: u8) -> u32 {
    let Some(path) = std::str::from_utf8(raw_path).ok().and_then(|p| CanonicalPath::parse(p).ok())
        else { return 2; };
    let Some(cap) = capability(cap) else { return 3; };
    let Some(assigned) = assignment_set(assignments) else { return 5; };
    let Some(store) = policy_store(table) else { return 4; };
    u32::from(store.authorize(&assigned, cap, &path))
}
fn main() -> io::Result<()> {
    let stdin = io::stdin();
    let mut output = io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        let line = line?;
        let fields: Vec<&str> = line.split('\t').collect();
        match fields[0] {
            "id" => {
                let value = unhex(fields[1]);
                let result = Id::parse(text(&value)).map(|_| 0).unwrap_or_else(code);
                writeln!(output, "{result}")?;
            }
            "path" => {
                let value = unhex(fields[1]);
                let result = CanonicalPath::parse(text(&value)).map(|_| 0).unwrap_or_else(code);
                writeln!(output, "{result}")?;
            }
            "prefix" | "relative" => {
                let path = unhex(fields[1]); let prefix = unhex(fields[2]);
                let result = parsed_pair(&path, &prefix).map(|(path, prefix)| {
                    if fields[0] == "prefix" { u32::from(path.matches_prefix(&prefix)) }
                    else { path.relative_to(&prefix).map(|tail| (path.as_str().len()-tail.len()) as u32)
                        .unwrap_or(u32::MAX) }
                }).unwrap_or_else(|error| error);
                writeln!(output, "{result}")?;
            }
            "child" => {
                let path = unhex(fields[1]); let id = unhex(fields[2]); let mut bytes = unhex(fields[3]);
                let result = (|| -> Result<u32, u32> {
                    let path = CanonicalPath::parse(text(&path)).map_err(|e| 0x8000_0000 | code(e))?;
                    let id = Id::parse(text(&id)).map_err(|e| 0x8000_0000 | code(e))?;
                    let child = path.child(&id).map_err(|e| 0x8000_0000 | code(e))?;
                    let value = child.as_str().as_bytes();
                    if value.len() > bytes.len() { return Err(0x8000_0100); }
                    bytes[..value.len()].copy_from_slice(value);
                    Ok(value.len() as u32)
                })().unwrap_or_else(|error| error);
                writeln!(output, "{result}\t{}", hex(&bytes))?;
            }
            "lease" => {
                let (status, after) = lease::oracle_transition(&unhex(fields[1]), &unhex(fields[2]));
                writeln!(output, "{status}\t{}", hex(&after))?;
            }
            "token" => {
                let (status, after) = token::oracle_transition(&unhex(fields[1]), &unhex(fields[2]));
                writeln!(output, "{status}\t{}", hex(&after))?;
            }
            "retention" => {
                let (status, after) = retention::oracle_transition(&unhex(fields[1]), &unhex(fields[2]));
                writeln!(output, "{status}\t{}", hex(&after))?;
            }
            "retention_policy" => {
                writeln!(output, "{}", retention::oracle_policy(&unhex(fields[1])))?;
            }
            "retention_prune" => {
                let (status, after) = retention::oracle_prune(&unhex(fields[1]),
                    fields[2].parse().expect("usize count"), &unhex(fields[3]));
                writeln!(output, "{status}\t{}", hex(&after))?;
            }
            "policy" => {
                let result = authorize(&unhex(fields[1]), &unhex(fields[2]), &unhex(fields[3]),
                                       fields[4].parse().expect("u8 capability"));
                writeln!(output, "{result}")?;
            }
            _ => panic!("unknown oracle command"),
        }
    }
    output.flush()
}
'''


class RustOracle:
    """One actual rustc compilation, with batched read-only observations."""

    def __init__(self, rustc=None):
        selected = rustc or os.environ.get("HEPTABAO_RUSTC") or shutil.which("rustc")
        if selected is None:
            raise RuntimeError("Set HEPTABAO_RUSTC to a Rust compiler; Rust differential qualification is required")
        self.rustc = Path(selected).resolve()
        self._temporary = tempfile.TemporaryDirectory(prefix="heptabao-rust-oracle-")
        work = Path(self._temporary.name)
        try:
            sources = {name: (ROOT / "crates" / f"heptabao-{name}" / "src" / "lib.rs").read_bytes()
                       for name in ("domain", "lease", "policy", "token", "retention")}
            domain = sources["domain"]
            first = domain.index(b"pub const MAX_ID_BYTES")
            last = domain.index(b"#[derive(Clone, Eq, PartialEq)]\npub struct SecretValue")
            excerpt = domain[first:last]
            (work / "domain.rs").write_bytes(b"use std::error::Error;\nuse std::fmt;\n" + excerpt)
            (work / "lease.rs").write_bytes(sources["lease"] + LEASE_ADAPTER.encode())
            (work / "policy.rs").write_bytes(sources["policy"])
            (work / "token.rs").write_bytes(sources["token"] + TOKEN_ADAPTER.encode())
            (work / "retention.rs").write_bytes(sources["retention"] + RETENTION_ADAPTER.encode())
            (work / "main.rs").write_text(MAIN)
            self.executable = work / "oracle"
            version = subprocess.run([str(self.rustc), "--version"], capture_output=True,
                                     text=True, check=True, timeout=10).stdout.strip()
            command = [str(self.rustc), "--edition=2024", "-C", "opt-level=2", "-A", "dead_code",
                       str(work / "main.rs"), "-o", str(self.executable)]
            compiled = subprocess.run(command, capture_output=True, text=True, timeout=60)
            if compiled.returncode:
                raise RuntimeError("Original Rust oracle compilation failed: " + compiled.stderr)
            self.identity = {"rustc": version, "source_sha256": {name: sha256(raw).hexdigest()
                            for name, raw in sources.items()}, "domain_excerpt_sha256": sha256(excerpt).hexdigest(),
                             "executable_sha256": sha256(self.executable.read_bytes()).hexdigest(),
                             "business_functions_modified": False}
        except BaseException:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        self._temporary.cleanup()

    def batch(self, commands):
        lines = []
        for command in commands:
            lines.append("\t".join(value.hex() if isinstance(value, (bytes, bytearray)) else str(value)
                                   for value in command))
        result = subprocess.run([str(self.executable)], input="\n".join(lines) + "\n",
                                capture_output=True, text=True, timeout=30)
        if result.returncode:
            raise RuntimeError("Original Rust oracle execution failed: " + result.stderr)
        observations = result.stdout.splitlines()
        if len(observations) != len(commands):
            raise RuntimeError("Original Rust oracle returned an incomplete batch")
        return [line.split("\t") for line in observations]

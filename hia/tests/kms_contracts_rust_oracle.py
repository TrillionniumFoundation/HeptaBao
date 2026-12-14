"""Unchanged complete KMS and domain crates with real pinned dependencies.

The complete KMS lib.rs is retained verbatim before a test-only private-state
adapter. Complete domain lib.rs/json.rs compile into a real heptabao_domain rlib
using actual serde_core (extern alias serde), serde_json and zeroize artifacts.
No SecretValue, KeyRecord, error type or business method is substituted.

Only fixed-wire admission, snapshot materialization/observation, enum transport
and the new bounded capacity refusal are adapter code. Every admitted catalog
operation calls the original method, including its mutation before generation
overflow. A successful original insertion exceeding capacity is discarded by
the bounded adapter; original empty-capability and duplicate errors are retained.
WrappedValue comparisons allocate at most the original 2 MiB boundary plus one;
they compare length validation, not HIA ownership or zeroization equivalence.
"""
from __future__ import annotations

from hashlib import sha256
import os
from pathlib import Path
import subprocess
import tempfile

from hia.tests.server_policy_constraints_oracle import verified_dependencies as verify_json_dependencies
from hia.tests.plugin_manifest_rust_oracle import verified_dependencies as verify_zeroize_dependencies

ROOT = Path(__file__).resolve().parents[2]
ORIGINALS = ("crates/heptabao-kms-contracts/src/lib.rs", "crates/heptabao-domain/src/lib.rs",
             "crates/heptabao-domain/src/json.rs")

ADAPTER = r'''

// Test-only byte transport and snapshot observation, appended after lib.rs.
const ORACLE_WIRE: u32 = 256;
const ORACLE_FULL: u32 = 257;
fn oracle_u64(raw: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(raw[at..at+8].try_into().unwrap())
}
fn oracle_u32(raw: &[u8], at: usize) -> usize {
    u32::from_le_bytes(raw[at..at+4].try_into().unwrap()) as usize
}
fn oracle_error(error: KmsError) -> u32 { error as u32 + 1 }
fn oracle_id(raw: &[u8]) -> Result<Id,u32> {
    // Id::parse takes String. Invalid UTF-8 request identifiers are not an
    // original typed-domain differential case; all compared strings are real.
    let value = std::str::from_utf8(raw).map_err(|_| ORACLE_WIRE)?;
    Id::parse(value).map_err(|error| 4096 | (error as u32 + 1))
}
fn oracle_capability(code: u8) -> Option<KmsCapability> {
    Some(match code {
        0 => KmsCapability::Wrap, 1 => KmsCapability::Unwrap,
        2 => KmsCapability::GenerateDataKey, 3 => KmsCapability::Sign,
        4 => KmsCapability::Verify, _ => return None,
    })
}
fn oracle_capabilities(mask: u8) -> BTreeSet<KmsCapability> {
    (0..5).filter(|bit| mask & (1 << bit) != 0)
        .map(|bit| oracle_capability(bit).unwrap()).collect()
}
fn oracle_capacity(raw: &[u8]) -> Option<usize> {
    let bytes = raw.len().checked_sub(16)?;
    let count = bytes / 96;
    if bytes % 96 != 0 || !(1..=512).contains(&count) { None } else { Some(count) }
}
fn oracle_snapshot(raw: &[u8]) -> Option<(KeyCatalog,usize)> {
    let capacity = oracle_capacity(raw)?;
    if &raw[..8] != b"HBKMSC01" || oracle_u32(raw,12) != capacity { return None; }
    let count = oracle_u32(raw,8);
    if count > capacity || raw[16+96*count..].iter().any(|&b| b != 0) { return None; }
    let mut catalog = KeyCatalog::default();
    let mut previous: Option<Id> = None;
    for row in raw[16..16+96*count].chunks_exact(96) {
        let length = usize::from(row[0]);
        if length > 64 || row[3..8].iter().any(|&b| b != 0)
                || row[32+length..].iter().any(|&b| b != 0)
                || row[2] == 0 || row[2] > 31 || oracle_u64(row,16) == 0 { return None; }
        let key_id = oracle_id(&row[32..32+length]).ok()?;
        if previous.as_ref().is_some_and(|old| old >= &key_id) { return None; }
        let version = KeyVersion::new(oracle_u64(row,8)).ok()?;
        let deadline = oracle_u64(row,24);
        if row[1] != 2 && deadline != 0 { return None; }
        let state = match row[1] {
            0 => KeyState::Enabled, 1 => KeyState::Disabled,
            2 => KeyState::PendingDestruction { not_before: Tick::new(deadline) },
            3 => KeyState::Destroyed, _ => return None,
        };
        previous = Some(key_id.clone());
        catalog.keys.insert(key_id.clone(), KeyRecord { key_id, version, state,
            capabilities: oracle_capabilities(row[2]), generation: oracle_u64(row,16) });
    }
    Some((catalog,capacity))
}
fn oracle_row(view: KeyView) -> Vec<u8> {
    let mut result = vec![0;96];
    let id = view.key_id.as_str().as_bytes();
    result[0] = id.len() as u8;
    let (state,deadline) = match view.state {
        KeyState::Enabled => (0,0), KeyState::Disabled => (1,0),
        KeyState::PendingDestruction { not_before } => (2,not_before.as_u64()),
        KeyState::Destroyed => (3,0),
    };
    result[1] = state;
    result[2] = view.capabilities.iter().fold(0,|bits,cap| bits | 1 << (*cap as u8));
    result[8..16].copy_from_slice(&view.version.as_u64().to_le_bytes());
    result[16..24].copy_from_slice(&view.generation.to_le_bytes());
    result[24..32].copy_from_slice(&deadline.to_le_bytes());
    result[32..32+id.len()].copy_from_slice(id);
    result
}
fn oracle_store(catalog: &KeyCatalog, capacity: usize) -> Vec<u8> {
    assert!(catalog.keys.len() <= capacity);
    let mut result = vec![0;16+96*capacity];
    result[..8].copy_from_slice(b"HBKMSC01");
    result[8..12].copy_from_slice(&(catalog.keys.len() as u32).to_le_bytes());
    result[12..16].copy_from_slice(&(capacity as u32).to_le_bytes());
    for (index,key) in catalog.keys.values().enumerate() {
        result[16+96*index..16+96*(index+1)].copy_from_slice(&oracle_row(key.view()));
    }
    result
}
fn oracle_request(raw: &[u8]) -> Result<(u8,Id,Option<KeyVersion>),u32> {
    if raw.len() != 112 || &raw[..8] != b"HBKMRQ01" { return Err(ORACLE_WIRE); }
    let op = raw[8];
    let length = usize::from(raw[9]);
    if !(1..=7).contains(&op) || length > 64 || raw[10] > 4 || raw[11] > 31
            || raw[12..16].iter().any(|&b| b != 0) || raw[104..].iter().any(|&b| b != 0)
            || raw[40+length..104].iter().any(|&b| b != 0)
            || (op != 3 && raw[10] != 0) || (op != 1 && raw[11] != 0)
            || (!matches!(op,1|3) && oracle_u64(raw,16) != 0)
            || (op != 6 && oracle_u64(raw,24) != 0)
            || (!matches!(op,6|7) && oracle_u64(raw,32) != 0) { return Err(ORACLE_WIRE); }
    let key_id = oracle_id(&raw[40..40+length])?;
    let version = if matches!(op,1|3) {
        Some(KeyVersion::new(oracle_u64(raw,16)).map_err(oracle_error)?)
    } else { None };
    Ok((op,key_id,version))
}
fn oracle_apply(raw: &[u8], before: &[u8], output: &[u8]) -> (u32,Vec<u8>,Vec<u8>) {
    let unchanged = |code| (code,before.to_vec(),output.to_vec());
    if output.len() != 96 { return unchanged(ORACLE_WIRE); }
    let (op,key_id,version) = match oracle_request(raw) { Ok(value) => value, Err(code) => return unchanged(code) };
    let Some((mut catalog,capacity)) = oracle_snapshot(before) else { return unchanged(ORACLE_WIRE); };
    let outcome: Result<Option<KeyView>,KmsError> = match op {
        1 => catalog.register(KeyRegistration { key_id, version: version.unwrap(),
                 capabilities: oracle_capabilities(raw[11]) }).map(Some),
        2 => catalog.view(&key_id).map(Some),
        3 => catalog.require_operation(&key_id,version.unwrap(),oracle_capability(raw[10]).unwrap()).map(|()| None),
        4 => catalog.disable(&key_id).map(Some),
        5 => catalog.enable(&key_id).map(Some),
        6 => catalog.schedule_destruction(&key_id,Tick::new(oracle_u64(raw,24)),Tick::new(oracle_u64(raw,32))).map(Some),
        7 => catalog.destroy(&key_id,Tick::new(oracle_u64(raw,32))).map(Some),
        _ => unreachable!(),
    };
    // Capacity is the new process profile, not an original KeyCatalog rule.
    if outcome.is_ok() && catalog.keys.len() > capacity { return unchanged(ORACLE_FULL); }
    let after = oracle_store(&catalog,capacity);
    match outcome {
        Ok(Some(view)) => (0,after,oracle_row(view)),
        Ok(None) => (0,after,output.to_vec()),
        Err(error) => (oracle_error(error),after,output.to_vec()),
    }
}
fn oracle_context(ns: &[u8], purpose: &[u8], digest: &[u8]) -> u32 {
    let Ok(digest) = <[u8;32]>::try_from(digest) else { return ORACLE_WIRE; };
    let ns = match oracle_id(ns) { Ok(value) => value, Err(code) => return code };
    let purpose = match oracle_id(purpose) { Ok(value) => value, Err(code) => return code };
    WrappingContext::new(ns,purpose,digest).map(|_| 0).unwrap_or_else(oracle_error)
}
fn oracle_retry(kind: u8, code: u8) -> u32 {
    const ERRORS: [KmsError;17] = [KmsError::InvalidKeyVersion,KmsError::InvalidAssociatedDataDigest,
        KmsError::InvalidWrappedValue,KmsError::MissingCapability,KmsError::DuplicateKey,
        KmsError::MissingKey,KmsError::KeyVersionMismatch,KmsError::KeyDisabled,
        KmsError::KeyPendingDestruction,KmsError::KeyDestroyed,KmsError::CapabilityDenied,
        KmsError::InvalidKeyTransition,KmsError::InvalidDestructionDeadline,KmsError::DestructionNotDue,
        KmsError::ProviderUnavailableBeforeEntry,KmsError::ProviderRejected,KmsError::GenerationOverflow];
    let outcome: KmsOutcome<()> = match (kind,code) {
        (0,0) => KmsOutcome::Completed(()),
        (1,1..=17) => KmsOutcome::FailedBeforeEntry(ERRORS[usize::from(code)-1]),
        (2,0) => KmsOutcome::OutcomeUnknownAfterEntry { reconciliation_reference: Id::parse("reconcile").unwrap() },
        _ => return ORACLE_WIRE,
    };
    outcome.retry_disposition() as u32
}
fn oracle_unhex(text: &str) -> Vec<u8> {
    if text == "-" { return Vec::new(); }
    assert!(text.len()%2 == 0);
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i+2],16).unwrap()).collect()
}
fn oracle_hex(raw: &[u8]) -> String {
    use std::fmt::Write as _;
    if raw.is_empty() { return "-".to_owned(); }
    let mut text = String::with_capacity(raw.len()*2);
    for byte in raw { write!(&mut text,"{byte:02x}").unwrap(); }
    text
}
pub fn oracle_main() {
    use std::io::{self,BufRead,Write};
    let stdin = io::stdin();
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        let line = line.unwrap(); let fields: Vec<_> = line.split_whitespace().collect();
        let mut buffers = Vec::new();
        let code = match fields[0] {
            "apply" => {
                let (status,after,out) = oracle_apply(&oracle_unhex(fields[1]),&oracle_unhex(fields[2]),&oracle_unhex(fields[3]));
                buffers.push(after); buffers.push(out); status
            },
            "init" => {
                let before = oracle_unhex(fields[1]);
                if let Some(capacity) = oracle_capacity(&before) {
                    buffers.push(oracle_store(&KeyCatalog::default(),capacity)); 0
                } else { buffers.push(before); ORACLE_WIRE }
            },
            "validate" => if oracle_snapshot(&oracle_unhex(fields[1])).is_some() { 0 } else { ORACLE_WIRE },
            "version" => KeyVersion::new(fields[1].parse().unwrap()).map(|_| 0).unwrap_or_else(oracle_error),
            "wrapped" => {
                let length: usize = fields[1].parse().unwrap();
                assert!(length <= MAX_WRAPPED_VALUE_BYTES+1,"oracle allocation exceeds ordinary boundary");
                WrappedValue::new(vec![0x17;length]).map(|_| 0).unwrap_or_else(oracle_error)
            },
            "context" => oracle_context(&oracle_unhex(fields[1]),&oracle_unhex(fields[2]),&oracle_unhex(fields[3])),
            "retry" => oracle_retry(fields[1].parse().unwrap(),fields[2].parse().unwrap()),
            _ => panic!("unknown test observation"),
        };
        write!(&mut stdout,"{code}").unwrap();
        for buffer in buffers { write!(&mut stdout," {}",oracle_hex(&buffer)).unwrap(); }
        writeln!(&mut stdout).unwrap();
    }
}
'''

MAIN = '#[path = "kms_with_adapter.rs"]\nmod original;\nfn main() { original::oracle_main(); }\n'


class KmsContractsRustOracle:
    def __init__(self, *, rustc=None, dependencies=None, zeroize_dependencies=None):
        selected = rustc or os.environ.get("HEPTABAO_RUSTC")
        deps = dependencies or os.environ.get("HEPTABAO_CONSTRAINTS_RUST_DEPS")
        zeroize = zeroize_dependencies or os.environ.get("HEPTABAO_PLUGIN_MANIFEST_DEPS")
        if not selected or not deps or not zeroize:
            raise RuntimeError("Original KMS oracle requires HEPTABAO_RUSTC, HEPTABAO_CONSTRAINTS_RUST_DEPS and HEPTABAO_PLUGIN_MANIFEST_DEPS")
        self.rustc = Path(selected).resolve()
        self.rust_version = self._run([self.rustc,"--version"]).strip()
        if not self.rust_version.startswith("rustc 1.95.0 "):
            raise RuntimeError("Original KMS oracle requires Rust 1.95.0")
        deps, json_identity = verify_json_dependencies(deps,self.rustc)
        zeroize, zeroize_identity = verify_zeroize_dependencies(zeroize,self.rustc)
        self.temporary = tempfile.TemporaryDirectory(prefix="heptabao-kms-rust-")
        self.work = Path(self.temporary.name)
        try:
            self.source_snapshots = {name:(ROOT/name).read_bytes() for name in ORIGINALS}
            domain = self.work/"domain"
            domain.mkdir()
            (domain/"lib.rs").write_bytes(self.source_snapshots[ORIGINALS[1]])
            (domain/"json.rs").write_bytes(self.source_snapshots[ORIGINALS[2]])
            self.domain_library = self.work/"libheptabao_domain.rlib"
            self.library_flags = ["--extern","zeroize="+str(zeroize/"libzeroize.rlib"),
                                  "-L","dependency="+str(deps),"-L","dependency="+str(zeroize)]
            self._run([self.rustc,"--edition=2024","--crate-name","heptabao_domain","--crate-type=rlib",
                       "-C","opt-level=2","-A","dead_code",domain/"lib.rs",
                       "--extern","serde="+str(deps/"libserde_core.rlib"),
                       "--extern","serde_json="+str(deps/"libserde_json.rlib"),
                       *self.library_flags,"-o",self.domain_library])
            self.kms_original = self.work/"kms_original.rs"
            self.kms_original.write_bytes(self.source_snapshots[ORIGINALS[0]])
            (self.work/"kms_with_adapter.rs").write_bytes(self.source_snapshots[ORIGINALS[0]]+ADAPTER.encode())
            (self.work/"main.rs").write_text(MAIN)
            self.executable = self.work/"oracle"
            self.library_flags += ["--extern","heptabao_domain="+str(self.domain_library),
                                   "-L","dependency="+str(self.work)]
            self._run([self.rustc,"--edition=2024","-C","opt-level=2","-A","dead_code",
                       self.work/"main.rs",*self.library_flags,"-o",self.executable])
            if (any((ROOT/name).read_bytes()!=raw for name,raw in self.source_snapshots.items())
                    or (domain/"lib.rs").read_bytes()!=self.source_snapshots[ORIGINALS[1]]
                    or (domain/"json.rs").read_bytes()!=self.source_snapshots[ORIGINALS[2]]
                    or self.kms_original.read_bytes()!=self.source_snapshots[ORIGINALS[0]]
                    or (self.work/"kms_with_adapter.rs").read_bytes()!=self.source_snapshots[ORIGINALS[0]]+ADAPTER.encode()):
                raise RuntimeError("Original KMS/domain source changed during oracle compilation")
            self.identity = {
                "schema":"heptabao.kms-contracts-original-rust-oracle.v1", "test_only":True,
                "rustc":self.rust_version,
                "original_sources":[{"path":name,"bytes":len(raw),"sha256":sha256(raw).hexdigest(),
                                     "copied_in_full":True} for name,raw in self.source_snapshots.items()],
                "original_business_functions_modified":False, "original_private_key_record_used":True,
                "original_secret_value_used":True, "complete_domain_rlib":True,
                "domain_rlib_sha256":sha256(self.domain_library.read_bytes()).hexdigest(),
                "json_dependencies":json_identity,"zeroize_dependencies":zeroize_identity,
                "serde_extern_alias":{"name":"serde","real_crate":"serde_core",
                                      "artifact_sha256":sha256((deps/"libserde_core.rlib").read_bytes()).hexdigest()},
                "adapter_sha256":sha256(ADAPTER.encode()).hexdigest(),
                "main_sha256":sha256(MAIN.encode()).hexdigest(),
                "executable_sha256":sha256(self.executable.read_bytes()).hexdigest(),
                "snapshot_capacity_profile":[1,512],"generation_zero_admitted":False,
                "original_store_unbounded":True,"payload_reconstruction_claimed":False,
                "wrapped_value_lifecycle_equivalence_claimed":False,
                "original_id_differential_requires_utf8":True,
                "wrapped_oracle_allocation_limit":2097153,
            }
        except BaseException:
            self.close()
            raise

    @staticmethod
    def _run(command, *, timeout=60):
        result = subprocess.run([str(value) for value in command],capture_output=True,text=True,timeout=timeout)
        if result.returncode:
            raise RuntimeError("Original KMS Rust command failed: "+repr(command)+"\n"+result.stderr)
        return result.stdout

    def batch(self, cases):
        if type(cases) not in (list,tuple) or not 1<=len(cases)<=4096:
            raise ValueError("KMS oracle batch requires 1..4096 observations")
        def field(value):
            if type(value) is bytes: return value.hex() or "-"
            if type(value) in (str,int): return str(value)
            raise ValueError("Unsupported KMS observation field")
        wire="\n".join(" ".join(map(field,case)) for case in cases)+"\n"
        result=subprocess.run([str(self.executable)],input=wire,capture_output=True,text=True,timeout=5)
        if result.returncode:
            raise RuntimeError("Original KMS oracle failed: "+result.stderr)
        rows=result.stdout.splitlines()
        if len(rows)!=len(cases): raise RuntimeError("Original KMS oracle returned incomplete observations")
        observed=[]
        for case,row in zip(cases,rows):
            fields=row.split()
            buffers=2 if case[0]=="apply" else 1 if case[0]=="init" else 0
            if len(fields)!=1+buffers: raise RuntimeError("Original KMS oracle result shape differs")
            observed.append((int(fields[0]),*(bytes.fromhex(v) if v!="-" else b"" for v in fields[1:])))
        return observed

    def run_original_tests(self):
        executable=self.work/"original-kms-tests"
        self._run([self.rustc,"--edition=2024","--test","-C","opt-level=2",self.kms_original,
                   *self.library_flags,"-o",executable])
        return self._run([executable,"--test-threads=1"],timeout=5)

    def close(self):
        self.temporary.cleanup()

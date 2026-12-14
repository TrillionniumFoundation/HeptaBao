"""Exact pure plugin-host source and actual Cargo.lock-matched Zeroizing<String>.

Business methods, all error variants and their implementations are unchanged
source excerpts. Only bounded wire admission/restoration/observation is new.
The original plugin-contracts source supplies descriptor getters, and the
original durable-service error type satisfies the unused HostError variant.
No substitute environment or zeroization type is defined.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib

from hia.tests.rust_oracle import RustOracle
from hia.tests.test_plugin_contracts_rust_differential import ADAPTER as DESCRIPTOR_ADAPTER

ROOT = Path(__file__).resolve().parents[2]
ZEROIZE_VERSION = '1.8.1'
ZEROIZE_COMMIT = '7050a8402b44344023cd8d27fe6e0e4055d6bdde'
ZEROIZE_REMOTE = 'https://github.com/RustCrypto/utils.git'


def run(command, **kwargs):
    result = subprocess.run([str(value) for value in command], capture_output=True, text=True,
                            timeout=kwargs.pop('timeout', 60), **kwargs)
    if result.returncode:
        raise RuntimeError('Plugin manifest oracle command failed: ' + repr(command) + '\n' + result.stderr)
    return result.stdout


def package_identity():
    lock = tomllib.loads((ROOT / 'Cargo.lock').read_text())
    return next(item for item in lock['package'] if (item['name'], item['version']) == ('zeroize', ZEROIZE_VERSION))


def build_dependencies(output, source, rustc, *, fetch=False):
    output, source, rustc = map(lambda p: Path(p).resolve(), (output, source, rustc))
    if output.exists() and any(output.iterdir()):
        raise ValueError('Dependency output must be new or empty')
    if not source.exists():
        if not fetch:
            raise RuntimeError('Missing pinned zeroize source; fetching requires --fetch')
        source.mkdir(parents=True)
        run(['git', 'init', '--quiet', source])
        run(['git', '-C', source, 'remote', 'add', 'origin', ZEROIZE_REMOTE])
        run(['git', '-C', source, 'fetch', '--quiet', '--depth=1', 'origin', ZEROIZE_COMMIT])
        run(['git', '-C', source, 'checkout', '--quiet', '--detach', 'FETCH_HEAD'])
    if run(['git', '-C', source, 'rev-parse', 'HEAD']).strip() != ZEROIZE_COMMIT or run(['git', '-C', source, 'status', '--porcelain']):
        raise RuntimeError('Pinned zeroize source identity/cleanliness mismatch')
    manifest = tomllib.loads((source / 'zeroize/Cargo.toml').read_text())
    if (manifest['package']['name'], manifest['package']['version']) != ('zeroize', ZEROIZE_VERSION):
        raise RuntimeError('zeroize package identity mismatch')
    output.mkdir(parents=True, exist_ok=True)
    artifact = output / 'libzeroize.rlib'
    run([rustc, '--crate-name', 'zeroize', '--edition=2021', '--crate-type=rlib', '-C', 'opt-level=2',
         '--cfg', 'feature="alloc"', source / 'zeroize/src/lib.rs', '-o', artifact])
    if run(['git', '-C', source, 'status', '--porcelain']):
        raise RuntimeError('Dependency build changed pinned zeroize source')
    receipt = {'schema': 'heptabao.plugin-manifest-oracle-dependencies.v1', 'test_only': True,
               'rustc': run([rustc, '--version']).strip(), 'zeroize': {'version': ZEROIZE_VERSION,
               'commit': ZEROIZE_COMMIT, 'features': ['alloc'], 'source': str(source),
               'cargo_lock_checksum': package_identity()['checksum'], 'artifact_sha256': sha256(artifact.read_bytes()).hexdigest()}}
    (output / 'dependencies.json').write_text(json.dumps(receipt, sort_keys=True, indent=2) + '\n')
    return receipt


def verified_dependencies(path, rustc):
    path = Path(path).resolve()
    receipt = json.loads((path / 'dependencies.json').read_text())
    item = receipt['zeroize']
    if (receipt.get('schema'), receipt.get('rustc'), item['version'], item['commit'], item['features'], item['cargo_lock_checksum']) != (
        'heptabao.plugin-manifest-oracle-dependencies.v1', run([rustc, '--version']).strip(), ZEROIZE_VERSION,
        ZEROIZE_COMMIT, ['alloc'], package_identity()['checksum']):
        raise RuntimeError('Plugin manifest dependency receipt/compiler mismatch')
    if sha256((path / 'libzeroize.rlib').read_bytes()).hexdigest() != item['artifact_sha256']:
        raise RuntimeError('Plugin manifest dependency artifact changed')
    return path, receipt


ADAPTER = r'''

fn oracle_u16(v: &[u8], p: usize) -> usize { u16::from_le_bytes(v[p..p+2].try_into().unwrap()) as usize }
fn oracle_u32(v: &[u8], p: usize) -> usize { u32::from_le_bytes(v[p..p+4].try_into().unwrap()) as usize }
fn oracle_u64(v: &[u8], p: usize) -> u64 { u64::from_le_bytes(v[p..p+8].try_into().unwrap()) }
fn oracle_zero(v: &[u8]) -> bool { v.iter().all(|v| *v == 0) }
fn oracle_ascii(v: &[u8]) -> String { v.iter().map(|b| if b.is_ascii() { *b as char } else { '\0' }).collect() }
fn oracle_id(q: &[u8], p: usize, n: usize) -> Result<Id, u32> {
    if n > 64 || !oracle_zero(&q[p+n..p+64]) { return Err(256); }
    Id::parse(oracle_ascii(&q[p..p+n])).map_err(|e| 4096 | (e as u32 + 1))
}
fn oracle_path(q: &[u8], p: usize, n: usize) -> Result<CanonicalPath, u32> {
    if n > 1024 || !oracle_zero(&q[p+n..p+1024]) { return Err(256); }
    CanonicalPath::parse(oracle_ascii(&q[p..p+n])).map_err(|e| 4096 | (e as u32 + 1))
}
fn oracle_error(error: PluginHostError) -> u32 {
    match error {
        PluginHostError::InvalidLimits => 2, PluginHostError::InvalidSandboxBinding => 3,
        PluginHostError::InvalidEnvironment => 4, PluginHostError::PluginNotEnabled => 5,
        PluginHostError::CapabilityDenied => 7,
        _ => panic!("unexpected error from pure original method"),
    }
}
fn oracle_binding(input: &[u8]) -> Result<SandboxBinding, u32> {
    if input.len() != 1200 || !oracle_zero(&input[4..8]) || !oracle_zero(&input[40..48]) { return Err(256); }
    let provider_id = oracle_id(input, 48, input[0] as usize)?;
    let command = oracle_path(input, 176, oracle_u16(input, 2))?;
    let profile_id = oracle_id(input, 112, input[1] as usize)?;
    Ok(SandboxBinding { provider_id, command, command_sha256: input[8..40].try_into().unwrap(), profile_id })
}
fn oracle_binding_wire(value: &SandboxBinding) -> Vec<u8> {
    let provider = value.provider_id.as_str().as_bytes();
    let profile = value.profile_id.as_str().as_bytes();
    let command = value.command.as_str().as_bytes();
    let mut out = vec![0;1200];
    out[0] = provider.len() as u8; out[1] = profile.len() as u8;
    out[2..4].copy_from_slice(&(command.len() as u16).to_le_bytes());
    out[8..40].copy_from_slice(&value.command_sha256);
    out[48..48+provider.len()].copy_from_slice(provider);
    out[112..112+profile.len()].copy_from_slice(profile);
    out[176..176+command.len()].copy_from_slice(command);
    out
}
fn oracle_limits_read(q: &[u8], p: usize) -> PluginLimits {
    PluginLimits { maximum_request_bytes: oracle_u64(q,p) as usize,
                   maximum_response_bytes: oracle_u64(q,p+8) as usize, timeout_ms: oracle_u64(q,p+16) }
}
pub fn oracle_limits(q: &[u8]) -> u32 {
    if q.len() != 24 { return 256; }
    oracle_limits_read(q,0).validate().map(|_| 0).unwrap_or_else(oracle_error)
}
pub fn oracle_sandbox(q: &[u8], output: &[u8]) -> (u32, Vec<u8>) {
    let reject = |code| (code, output.to_vec());
    if output.len() != 1200 { return reject(256); }
    let value = match oracle_binding(q) { Ok(v) => v, Err(e) => return reject(e) };
    match SandboxBinding::new(value.provider_id, value.command, value.command_sha256, value.profile_id) {
        Ok(v) => (0, oracle_binding_wire(&v)), Err(e) => reject(oracle_error(e)),
    }
}
fn oracle_operation_read(op: u32) -> Option<PluginOperation> {
    Some(match op { 0 => PluginOperation::Read, 1 => PluginOperation::Write, 2 => PluginOperation::Issue,
                   3 => PluginOperation::Renew, 4 => PluginOperation::Revoke, _ => return None })
}
pub fn oracle_operation(op: u32, output: &[u8]) -> (u32, Vec<u8>) {
    let Some(operation) = oracle_operation_read(op) else { return (256,output.to_vec()); };
    if output.len() != 16 { return (256,output.to_vec()); }
    let mut out = vec![0;16];
    out[0] = operation.tag();
    let name = operation.as_str().as_bytes();
    out[1] = name.len() as u8;
    out[8..8+name.len()].copy_from_slice(name);
    (0,out)
}
fn oracle_config(input: &[u8]) -> Option<(PluginLimits, BTreeSet<PluginOperation>, BTreeSet<String>)> {
    if input.len() < 40 || input.len() > 1048576 || oracle_u32(input,0) > 31
        || !oracle_zero(&input[4..8]) || !oracle_zero(&input[12..16]) || oracle_u32(input,8) > 4096 { return None; }
    let mask = oracle_u32(input,0);
    let operations = (0..5).filter(|op| mask & (1 << op) != 0).map(|op| oracle_operation_read(op).unwrap()).collect();
    let mut names = BTreeSet::new(); let mut previous: Option<String> = None; let mut pos = 40;
    for _ in 0..oracle_u32(input,8) {
        let head = input.get(pos..pos+2)?;
        let size = oracle_u16(head,0); pos += 2;
        let name = std::str::from_utf8(input.get(pos..pos+size)?).ok()?.to_owned(); pos += size;
        if previous.as_ref().is_some_and(|old| old >= &name) { return None; }
        previous = Some(name.clone()); names.insert(name);
    }
    (pos == input.len()).then_some((oracle_limits_read(input,16),operations,names))
}
fn oracle_manifest_wire(manifest: &PluginManifest) -> Vec<u8> {
    let mut config = Vec::new();
    let mut mask = 0u32;
    for operation in manifest.operations() { mask |= 1 << (operation.tag()-1); }
    config.extend_from_slice(&mask.to_le_bytes()); config.extend_from_slice(&0u32.to_le_bytes());
    config.extend_from_slice(&(manifest.environment_allowlist().len() as u32).to_le_bytes());
    config.extend_from_slice(&0u32.to_le_bytes());
    let limits = manifest.limits();
    for value in [limits.maximum_request_bytes as u64, limits.maximum_response_bytes as u64, limits.timeout_ms] {
        config.extend_from_slice(&value.to_le_bytes());
    }
    for name in manifest.environment_allowlist() {
        config.extend_from_slice(&(name.len() as u16).to_le_bytes()); config.extend_from_slice(name.as_bytes());
    }
    let mut out = vec![0;6656]; out[..4].copy_from_slice(b"HPM1");
    out[4..8].copy_from_slice(&((2352+config.len()) as u32).to_le_bytes());
    out[8..12].copy_from_slice(&(config.len() as u32).to_le_bytes());
    out[16..1152].copy_from_slice(&crate::plugin::manifest_descriptor_wire(manifest.descriptor()));
    out[1152..2352].copy_from_slice(&oracle_binding_wire(manifest.sandbox()));
    out[2352..2352+config.len()].copy_from_slice(&config);
    out
}
pub fn oracle_new(descriptor: &[u8], sandbox: &[u8], config: &[u8], output: &[u8]) -> (u32, Vec<u8>) {
    let reject = |code| (code, output.to_vec());
    if output.len() != 6656 { return reject(256); }
    let Some(descriptor) = crate::plugin::manifest_read_descriptor(descriptor) else { return reject(256); };
    let Ok(sandbox) = oracle_binding(sandbox) else { return reject(256); };
    let Some((limits, operations, names)) = oracle_config(config) else { return reject(256); };
    match PluginManifest::new(descriptor, sandbox, limits, operations, names) {
        Ok(manifest) => (0,oracle_manifest_wire(&manifest)), Err(error) => reject(oracle_error(error)),
    }
}
fn oracle_environment(index: &[u8], pool: &[u8]) -> Option<SecretEnvironment> {
    if index.len() != 4624 || pool.len() > 1048576 || &index[..4] != b"HPE1" { return None; }
    let capacity = oracle_u32(index,4); let used = oracle_u32(index,8); let count = oracle_u32(index,12);
    if capacity != pool.len() || used > capacity || count > 64
        || !oracle_zero(&index[16+72*count..]) || !oracle_zero(&pool[used..]) { return None; }
    let mut environment = SecretEnvironment::new();
    let mut previous: Option<String> = None; let mut pos = 0;
    for i in 0..count {
        let p = 16+72*i; let nl = index[p] as usize; let vl = oracle_u16(index,p+2);
        if nl > 64 || index[p+1] != 0 || oracle_u32(index,p+4) != pos || pos+vl > used
            || !oracle_zero(&index[p+8+nl..p+72]) { return None; }
        let name = std::str::from_utf8(&index[p+8..p+8+nl]).ok()?.to_owned();
        let value = std::str::from_utf8(&pool[pos..pos+vl]).ok()?.to_owned();
        if previous.as_ref().is_some_and(|old| old >= &name) { return None; }
        // Admit each restored row with the actual original insert method.
        environment.insert(&name,value).ok()?;
        previous = Some(name); pos += vl;
    }
    (pos == used).then_some(environment)
}
fn oracle_environment_wire(environment: &SecretEnvironment, capacity: usize) -> Option<(Vec<u8>,Vec<u8>)> {
    let entries: Vec<_> = environment.iter().collect();
    let used: usize = entries.iter().map(|(_,value)| value.len()).sum();
    if used > capacity { return None; }
    let mut index = vec![0;4624]; let mut pool = vec![0;capacity]; let mut pos = 0;
    index[..4].copy_from_slice(b"HPE1");
    for (p,value) in [(4,capacity),(8,used),(12,entries.len())] {
        index[p..p+4].copy_from_slice(&(value as u32).to_le_bytes());
    }
    for (i,(name,value)) in entries.into_iter().enumerate() {
        let p = 16+72*i; index[p] = name.len() as u8;
        index[p+2..p+4].copy_from_slice(&(value.len() as u16).to_le_bytes());
        index[p+4..p+8].copy_from_slice(&(pos as u32).to_le_bytes());
        index[p+8..p+8+name.len()].copy_from_slice(name.as_bytes());
        pool[pos..pos+value.len()].copy_from_slice(value.as_bytes()); pos += value.len();
    }
    Some((index,pool))
}
pub fn oracle_environment_validate(index: &[u8], pool: &[u8]) -> u32 {
    if oracle_environment(index,pool).is_some() { 0 } else { 256 }
}
pub fn oracle_environment_new(index: &[u8], pool: &[u8]) -> (u32,Vec<u8>,Vec<u8>) {
    if index.len() != 4624 || pool.len() > 1048576 { return (256,index.to_vec(),pool.to_vec()); }
    let (index,pool) = oracle_environment_wire(&SecretEnvironment::new(),pool.len()).unwrap();
    (0,index,pool)
}
fn oracle_environment_request(q: &[u8]) -> Option<(String,String)> {
    if q.len() < 8 || q.len() > 1048576 || !oracle_zero(&q[2..4]) { return None; }
    let nl = oracle_u16(q,0); let vl = oracle_u32(q,4);
    if 8+nl+vl != q.len() { return None; }
    Some((std::str::from_utf8(&q[8..8+nl]).ok()?.to_owned(),std::str::from_utf8(&q[8+nl..]).ok()?.to_owned()))
}
pub fn oracle_environment_insert(q: &[u8], index: &[u8], pool: &[u8]) -> (u32,Vec<u8>,Vec<u8>) {
    let reject = |code| (code,index.to_vec(),pool.to_vec());
    let Some((name,value)) = oracle_environment_request(q) else { return reject(256); };
    let Some(mut environment) = oracle_environment(index,pool) else { return reject(256); };
    if let Err(error) = environment.insert(&name,value) { return reject(oracle_error(error)); }
    let Some((index,pool)) = oracle_environment_wire(&environment,pool.len()) else { return reject(257); };
    (0,index,pool)
}
'''

MAIN = r'''
#![forbid(unsafe_code)]
extern crate self as heptabao_domain;
extern crate self as heptabao_plugin_contracts;
extern crate self as heptabao_durable_service;
mod domain;
mod plugin;
mod service_error;
mod host;
pub use domain::{CanonicalPath, DomainError, Id};
pub use plugin::{PluginDescriptor, PluginKind, PluginStatus};
pub use service_error::ServiceError;
use std::io::{self, BufRead, Write};
fn unhex(input: &str) -> Vec<u8> {
    input.as_bytes().chunks_exact(2).map(|v| {
        u8::from_str_radix(std::str::from_utf8(v).expect("hex ASCII"),16).expect("hex byte")
    }).collect()
}
fn hex(input: &[u8]) -> String {
    use std::fmt::Write;
    let mut result = String::new();
    for byte in input { write!(&mut result,"{byte:02x}").unwrap(); }
    result
}
fn main() -> io::Result<()> {
    let stdin = io::stdin(); let mut output = io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        let line = line?; let fields: Vec<&str> = line.split('\t').collect();
        let (status,arguments) = if fields[0] == "plugin_manifest_operation" {
            let op = fields[1].parse::<u32>().unwrap();
            let (status,out) = host::oracle_operation(op,&unhex(fields[2]));
            (status,vec![op.to_string(),hex(&out)])
        } else {
            let mut args: Vec<Vec<u8>> = fields[1..].iter().map(|s| unhex(s)).collect();
            let status = match fields[0] {
                "plugin_manifest_limits" => host::oracle_limits(&args[0]),
                "plugin_manifest_sandbox" => {
                    let (status,out) = host::oracle_sandbox(&args[0],&args[1]); args[1] = out; status
                },
                "plugin_manifest_new" => {
                    let (status,out) = host::oracle_new(&args[0],&args[1],&args[2],&args[3]); args[3] = out; status
                },
                "plugin_manifest_environment_validate" => host::oracle_environment_validate(&args[0],&args[1]),
                "plugin_manifest_environment_new" => {
                    let (status,index,pool) = host::oracle_environment_new(&args[0],&args[1]);
                    args[0] = index; args[1] = pool; status
                },
                "plugin_manifest_environment_insert" => {
                    let (status,index,pool) = host::oracle_environment_insert(&args[0],&args[1],&args[2]);
                    args[1] = index; args[2] = pool; status
                },
                _ => panic!("unknown original oracle operation"),
            };
            (status,args.iter().map(|v| hex(v)).collect())
        };
        writeln!(output,"{status}\t{}",arguments.join("\t"))?;
    }
    output.flush()
}
'''


class PluginManifestRustOracle(RustOracle):
    def __init__(self, rustc=None, dependencies=None):
        selected = rustc or os.environ.get('HEPTABAO_RUSTC') or shutil.which('rustc')
        if selected is None:
            raise RuntimeError('Set HEPTABAO_RUSTC; original Rust execution is required')
        self.rustc = Path(selected).resolve()
        selected_deps = dependencies or os.environ.get('HEPTABAO_PLUGIN_MANIFEST_DEPS')
        if selected_deps is None:
            raise RuntimeError('Set HEPTABAO_PLUGIN_MANIFEST_DEPS; build pinned real zeroize with this module CLI')
        deps, receipt = verified_dependencies(selected_deps, self.rustc)
        self._temporary = tempfile.TemporaryDirectory(prefix='heptabao-plugin-manifest-oracle-')
        work = Path(self._temporary.name)
        try:
            domain = (ROOT / 'crates/heptabao-domain/src/lib.rs').read_bytes()
            plugin = (ROOT / 'crates/heptabao-plugin-contracts/src/lib.rs').read_bytes()
            sdk_paths = (ROOT / 'crates/heptabao-plugin-contracts/src/sdk_paths.rs').read_bytes()
            host = (ROOT / 'crates/heptabao-plugin-host/src/lib.rs').read_bytes()
            service = (ROOT / 'crates/heptabao-durable-service/src/lib.rs').read_bytes()
            domain_excerpt = domain[domain.index(b'pub const MAX_ID_BYTES'):
                domain.index(b'#[derive(Clone, Eq, PartialEq)]\npub struct SecretValue')]
            constructors = host[host.index(b'const MAX_REQUEST_BYTES:'):
                host.index(b'#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub enum SandboxFailure')]
            name_validation = host[host.index(b'fn valid_environment_name('):host.index(b'fn sha256(')]
            errors = host[host.index(b'#[derive(Debug)]\npub enum PluginHostError'):
                host.index(b'#[cfg(test)]\nmod tests')]
            service_errors = service[service.index(b'#[derive(Debug)]\npub enum ServiceError'):
                service.index(b'#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]\nstruct RequestKey')]
            (work / 'domain.rs').write_bytes(b'use std::error::Error;\nuse std::fmt;\n' + domain_excerpt)
            (work / 'service_error.rs').write_bytes(b'use std::fmt;\n' + service_errors)
            plugin_adapter = (DESCRIPTOR_ADAPTER + '\npub fn manifest_read_descriptor(input:&[u8])->Option<PluginDescriptor>{oracle_fixed(input)}\n'
                              'pub fn manifest_descriptor_wire(value:&PluginDescriptor)->Vec<u8>{oracle_wire(value)}\n')
            (work / 'plugin.rs').write_bytes(plugin + plugin_adapter.encode())
            (work / 'plugin').mkdir()
            (work / 'plugin/sdk_paths.rs').write_bytes(sdk_paths)
            imports = (b'use std::collections::{BTreeMap,BTreeSet};\nuse std::error::Error;\nuse std::fmt;\n'
                       b'use heptabao_domain::{CanonicalPath,DomainError,Id};\n'
                       b'use heptabao_plugin_contracts::{PluginDescriptor,PluginKind,PluginStatus};\n'
                       b'use zeroize::Zeroizing;\n')
            (work / 'host.rs').write_bytes(imports + constructors + name_validation + errors + ADAPTER.encode())
            (work / 'main.rs').write_text(MAIN)
            self.executable = work / 'oracle'
            run([self.rustc, '--edition=2024', '-C', 'opt-level=2', '-A', 'dead_code',
                 '--extern', 'zeroize=' + str(deps / 'libzeroize.rlib'), '-L', 'dependency=' + str(deps),
                 work / 'main.rs', '-o', self.executable])
            self.identity = {'rustc': run([self.rustc, '--version']).strip(),
                'source_sha256': {name: sha256(value).hexdigest() for name, value in
                    (('domain',domain),('plugin_contracts',plugin),('plugin_host',host),('durable_service',service))},
                'excerpt_sha256': {name: sha256(value).hexdigest() for name, value in
                    (('domain',domain_excerpt),('constructors',constructors),('name_validation',name_validation),
                     ('host_errors',errors),('service_errors',service_errors))},
                'dependencies': receipt, 'real_zeroizing_string': True, 'business_functions_modified': False,
                'execution_or_provider_transport_included': False,
                'executable_sha256': sha256(self.executable.read_bytes()).hexdigest()}
        except BaseException:
            self.close()
            raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-dependencies', required=True)
    parser.add_argument('--source', required=True)
    parser.add_argument('--rustc', required=True)
    parser.add_argument('--fetch', action='store_true')
    args = parser.parse_args()
    print(json.dumps(build_dependencies(args.build_dependencies, args.source, args.rustc, fetch=args.fetch),
                     sort_keys=True, indent=2))

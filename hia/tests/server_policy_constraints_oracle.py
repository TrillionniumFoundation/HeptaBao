"""Exact primary-server ACL source with real, pinned serde_json::Value.

The oracle copies auth_acl.rs up to its tests verbatim; path matching/path and
parameter-name admission come from exact auth.rs excerpts. Bounds::validate,
merge and allows are copied from auth_acl_wrapping.rs unchanged. Only the wire
decoder, source composition and observation adapter are new. JSON/HCL policy
parsing, identity, time validity, service/principal admission are outside scope.

Build actual Cargo.lock-matched dependencies once with this module's CLI, then
set HEPTABAO_CONSTRAINTS_RUST_DEPS to its output for tests. Builds never mutate
upstream source and fetching is explicit. No replacement serde Value exists.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[2]
PINS = {
    "itoa": ("1.0.18", "https://github.com/dtolnay/itoa.git", "af77385d0daf4d0e949e81f2588be2e44f69f086", "", (), ()),
    "memchr": ("2.8.3", "https://github.com/BurntSushi/memchr.git", "5fdb40c054e1fff359a2f7bdf7f87a13b34b465d", "", ("std", "alloc"), ()),
    "zmij": ("1.0.23", "https://github.com/dtolnay/zmij.git", "7b7cc48b58028e8af7be87e94c0c1c8936f1a57c", "", (), ()),
    "serde_core": ("1.0.229", "https://github.com/serde-rs/serde.git", "7fc3b4c30c94f73a96ebd1553f2b090d928fc3a8", "serde_core", ("std",), ()),
    "serde_json": ("1.0.151", "https://github.com/serde-rs/json.git", "de8500740cdcabffb9734f503e4889def823cf10", "", ("default", "std", "raw_value", "arbitrary_precision"), ("itoa", "memchr", "zmij", "serde_core")),
}


def run(command, *, env=None, cwd=None, timeout=180):
    result = subprocess.run([str(value) for value in command], capture_output=True, text=True,
                            env=env, cwd=cwd, timeout=timeout)
    if result.returncode:
        raise RuntimeError("Constraint oracle command failed: " + repr(command) + "\n" + result.stderr)
    return result.stdout


def build_dependencies(output, rustc, sources, fetch=False):
    output = Path(output).resolve()
    if output.exists() and any(output.iterdir()):
        raise ValueError("Dependency output must be new or empty")
    output.mkdir(parents=True, exist_ok=True)
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise RuntimeError("This dependency build recipe is qualified for Linux x86_64")
    packages = {(p["name"], p["version"]): p for p in tomllib.loads((ROOT/"Cargo.lock").read_text())["package"]}
    receipts = {}
    for name, (version, remote, commit, subdir, features, dependencies) in PINS.items():
        source = Path(sources[name]).resolve()
        if not source.exists():
            if not fetch:
                raise RuntimeError("Missing pinned source; supply --fetch explicitly: " + str(source))
            source.mkdir(parents=True)
            run(["git", "init", "--quiet", source])
            run(["git", "-C", source, "remote", "add", "origin", remote])
            run(["git", "-C", source, "fetch", "--quiet", "--depth=1", "origin", commit])
            run(["git", "-C", source, "checkout", "--quiet", "--detach", "FETCH_HEAD"])
        if run(["git", "-C", source, "rev-parse", "HEAD"]).strip() != commit or run(["git", "-C", source, "status", "--porcelain"]):
            raise RuntimeError("Dependency source pin/cleanliness mismatch: " + name)
        crate = source/subdir
        manifest = tomllib.loads((crate/"Cargo.toml").read_text())
        if (manifest["package"]["name"], manifest["package"]["version"]) != (name, version):
            raise RuntimeError("Dependency manifest identity mismatch: " + name)
        package = packages.get((name, version))
        if package is None:
            raise RuntimeError("Dependency pin disagrees with current Cargo.lock: " + name)
        generated = output/name
        generated.mkdir()
        env = dict(os.environ, RUSTC=str(rustc), OUT_DIR=str(generated), TARGET="x86_64-unknown-linux-gnu",
                   OPT_LEVEL="2", CARGO_PKG_VERSION_PATCH=version.split(".")[-1],
                   CARGO_CFG_TARGET_ARCH="x86_64", CARGO_CFG_TARGET_POINTER_WIDTH="64")
        cfg = []
        if (crate/"build.rs").exists():
            run([rustc, "--edition=2021", crate/"build.rs", "-o", generated/"build-script"], env=env, cwd=crate)
            directives = run([generated/"build-script"], env=env, cwd=crate)
            (generated/"build-output.txt").write_text(directives)
            for line in directives.splitlines():
                if line.startswith("cargo:rustc-cfg="):
                    cfg += ["--cfg", line.partition("=")[2]]
                elif line.startswith("cargo:rustc-check-cfg="):
                    cfg += ["--check-cfg", line.partition("=")[2]]
        artifact = output/("lib"+name+".rlib")
        command = [rustc, "--crate-name", name, "--edition=2021", "--crate-type=rlib", "-C", "opt-level=2",
                   crate/"src/lib.rs", "-o", artifact, "-L", "dependency="+str(output)]
        for feature in features:
            command += ["--cfg", 'feature="'+feature+'"']
        for dependency in dependencies:
            command += ["--extern", dependency+"="+str(output/("lib"+dependency+".rlib"))]
        run(command+cfg, env=env, cwd=crate)
        if run(["git", "-C", source, "status", "--porcelain"]):
            raise RuntimeError("Build changed upstream source: " + name)
        receipts[name] = {"version": version, "commit": commit, "features": list(features),
                          "source": str(source), "cargo_lock_checksum": package["checksum"],
                          "artifact_sha256": sha256(artifact.read_bytes()).hexdigest()}
        print("Built", name, version, flush=True)
    receipt = {"schema": "heptabao.constraint-oracle-dependencies.v1", "test_only": True,
               "rustc": run([rustc, "--version"]).strip(), "crates": receipts}
    (output/"dependencies.json").write_text(json.dumps(receipt, sort_keys=True, indent=2)+"\n")
    return receipt


def verified_dependencies(path, rustc):
    path = Path(path).resolve()
    receipt = json.loads((path/"dependencies.json").read_text())
    if receipt.get("schema") != "heptabao.constraint-oracle-dependencies.v1" or receipt.get("rustc") != run([rustc, "--version"]).strip():
        raise RuntimeError("Constraint oracle dependency receipt/compiler mismatch")
    packages = {(p["name"], p["version"]): p for p in tomllib.loads((ROOT/"Cargo.lock").read_text())["package"]}
    for name, (version, _, commit, _, features, _) in PINS.items():
        item = receipt["crates"][name]
        if (item["version"], item["commit"], item["features"], item["cargo_lock_checksum"]) != (
            version, commit, list(features), packages[(name, version)]["checksum"]):
            raise RuntimeError("Constraint oracle dependency identity mismatch: " + name)
        if sha256((path/("lib"+name+".rlib")).read_bytes()).hexdigest() != item["artifact_sha256"]:
            raise RuntimeError("Constraint oracle dependency artifact changed: " + name)
    return path, receipt


ADAPTER = r'''
use serde_json::{Value, Number};
use std::collections::{BTreeMap, BTreeSet};
fn word(raw: &[u8], at: usize, n: usize) -> usize {
    raw[at..at+n].iter().enumerate().fold(0, |v,(i,b)| v | (*b as usize) << (8*i))
}
fn number(raw: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(raw[at..at+8].try_into().unwrap())
}
fn node(raw: &[u8], at: usize, end: usize, depth: u8, count: &mut usize) -> Option<(String,Value,usize)> {
    if end.checked_sub(at)? < 16 || depth > 32 || *count >= 4096 { return None; }
    *count += 1;
    let tag = raw[at];
    let kl = word(raw,at+2,2); let dl = word(raw,at+4,4);
    let size = word(raw,at+8,4); let children = word(raw,at+12,4);
    if raw[at+1] != depth || tag > 6 || size < 16+kl+dl || size > end-at || children > 4096 { return None; }
    let key = std::str::from_utf8(&raw[at+16..at+16+kl]).ok()?.to_owned();
    let data = &raw[at+16+kl..at+16+kl+dl];
    let limit = at+size;
    let value = match tag {
        0..=4 => {
            if children != 0 || size != 16+kl+dl { return None; }
            match tag {
                0 if dl == 0 => Value::Null,
                1 if dl == 0 => Value::Bool(false),
                2 if dl == 0 => Value::Bool(true),
                3 if dl == 8 => Value::Number(Number::from_f64(f64::from_le_bytes(data.try_into().ok()?))?),
                4 => Value::String(std::str::from_utf8(data).ok()?.to_owned()),
                _ => return None,
            }
        },
        5..=6 => {
            if dl != 0 { return None; }
            let mut cursor = at+16+kl;
            let mut array = Vec::new(); let mut object = serde_json::Map::new();
            let mut previous: Option<String> = None;
            for _ in 0..children {
                let (child_key, child, next) = node(raw,cursor,limit,depth+1,count)?;
                if tag == 5 {
                    if !child_key.is_empty() { return None; }
                    array.push(child);
                } else {
                    if previous.as_ref().is_some_and(|old| old >= &child_key) { return None; }
                    previous = Some(child_key.clone()); object.insert(child_key,child);
                }
                cursor = next;
            }
            if cursor != limit { return None; }
            if tag == 5 { Value::Array(array) } else { Value::Object(object) }
        },
        _ => return None,
    };
    Some((key,value,limit))
}
fn value(raw: &[u8]) -> Option<Value> {
    if raw.len() < 16 || raw.len() > 1048576 { return None; }
    let (key,value,end) = node(raw,0,raw.len(),0,&mut 0)?;
    if !key.is_empty() || end != raw.len() { return None; }
    Some(value)
}
fn parameter_map(raw: &[u8], value: Value) -> Option<acl::ParameterMap> {
    let Value::Object(map) = value else { return None; };
    if map.len() > 128 { return None; }
    let mut offset = 16;
    let mut result = BTreeMap::new();
    for (key,value) in map {
        if normalize_parameter_name(&key).ok()? != key { return None; }
        let Value::Array(values) = value else { return None; };
        if values.len() > 128 { return None; }
        let mut entry = offset+16+word(raw,offset+2,2);
        let end = offset+word(raw,offset+8,4);
        while entry < end {
            let size = word(raw,entry+8,4);
            if size > 16384 { return None; }
            entry += size;
        }
        result.insert(key,values);
        offset = end;
    }
    Some(result)
}
struct ParsedRule { path: String, allowed: acl::ParameterMap, denied: acl::ParameterMap,
    required: BTreeSet<String>, wrapping: acl_wrapping::Bounds }
fn rules(raw: &[u8]) -> Option<Vec<ParsedRule>> {
    if raw.len() < 16 || raw.len() > 1048576 || &raw[..8] != b"HBPSC001"
        || word(raw,8,4) > 4096 || word(raw,12,4) != 0 { return None; }
    let mut result = Vec::new(); let mut row = 16;
    for _ in 0..word(raw,8,4) {
        if raw.len()-row < 40 { return None; }
        let size = word(raw,row,4); let plen = word(raw,row+4,2);
        let al = word(raw,row+8,4); let dl = word(raw,row+12,4); let rl = word(raw,row+16,4);
        if size != 40+plen+al+dl+rl || size > raw.len()-row || word(raw,row+6,2) != 0 || word(raw,row+20,4) != 0 { return None; }
        let wrapping = acl_wrapping::Bounds { min: number(raw,row+24), max: number(raw,row+32) };
        wrapping.validate().ok()?;
        let path = std::str::from_utf8(&raw[row+40..row+40+plen]).ok()?.to_owned();
        validate_path(&path,true).ok()?;
        let a = row+40+plen; let d = a+al; let r = d+dl;
        let allowed = parameter_map(&raw[a..d],value(&raw[a..d])?)?;
        let denied = parameter_map(&raw[d..r],value(&raw[d..r])?)?;
        let Value::Array(names) = value(&raw[r..r+rl])? else { return None; };
        if names.len() > 128 { return None; }
        let mut required = BTreeSet::new(); let mut previous: Option<String> = None;
        for name in names {
            let Value::String(name) = name else { return None; };
            if normalize_parameter_name(&name).ok()? != name || previous.as_ref().is_some_and(|old| old >= &name) { return None; }
            previous = Some(name.clone()); required.insert(name);
        }
        result.push(ParsedRule { path, allowed, denied, required, wrapping });
        row += size;
    }
    (row == raw.len()).then_some(result)
}
pub fn run(operation: &str, args: &[Vec<u8>], present: u32, ttl: u64) -> u32 {
    if operation == "validate_value" { return if value(&args[0]).is_some() { 0 } else { 258 }; }
    if operation == "validate_table" { return if rules(&args[0]).is_some() { 0 } else { 256 }; }
    if operation == "deep_equal" || operation == "value_matches" {
        let (Some(a),Some(b)) = (value(&args[0]),value(&args[1])) else { return 258; };
        return u32::from(if operation == "deep_equal" { acl::observe_deep(&a,&b) } else { acl::observe_match(&a,&b) });
    }
    if operation != "parameters" && present > 1 { return 256; }
    let Some(rows) = rules(&args[0]) else { return 256; };
    let body = if operation != "wrapping" {
        let Some(body) = value(&args[if operation == "evaluate" {3} else {2}]) else { return 258; };
        body
    } else { Value::Null };
    if args[1].is_empty() || args[1].len() > 2048 { return 1; }
    let Ok(path) = std::str::from_utf8(&args[1]) else { return 257; };
    if validate_path(path,false).is_err() { return 1; }
    if operation != "parameters" {
        let mut wrapping = acl::Decision::default();
        for row in &rows { wrapping.consider_wrapping(&row.path,row.wrapping,path); }
        if !wrapping.wrapping_allowed((present == 1).then_some(ttl)) { return 3; }
        if operation == "wrapping" { return 0; }
        if !matches!(args[2].as_slice(),b"GET"|b"HEAD"|b"POST"|b"PUT"|b"PATCH") { return 0; }
    }
    let mut decision = acl::Decision::default();
    for row in &rows { decision.consider_parameters(&row.path,&row.allowed,&row.denied,&row.required,path); }
    if decision.parameters_allowed(&body) { 0 } else { 3 }
}
'''

MAIN = r'''
#![forbid(unsafe_code)]
mod auth;
use std::io::{self,BufRead,Write};
fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len()%2,0);
    text.as_bytes().chunks_exact(2).map(|p|u8::from_str_radix(std::str::from_utf8(p).unwrap(),16).unwrap()).collect()
}
fn main() -> io::Result<()> {
    let mut output = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line?; let mut parts = line.split('\t');
        let operation=parts.next().unwrap(); let present=parts.next().unwrap().parse().unwrap();
        let ttl=parts.next().unwrap().parse().unwrap(); let args=parts.map(unhex).collect::<Vec<_>>();
        writeln!(output,"{}",auth::run(operation,&args,present,ttl))?;
    }
    output.flush()
}
'''


def excerpt(source, start, end):
    if source.count(start) != 1 or source.count(end) != 1:
        raise RuntimeError("Production constraint source boundaries changed")
    return source[source.index(start):source.index(end)]


class ServerPolicyConstraintsOracle:
    def __init__(self, rustc=None, dependencies=None):
        selected = rustc or os.environ.get("HEPTABAO_RUSTC") or shutil.which("rustc")
        deps = dependencies or os.environ.get("HEPTABAO_CONSTRAINTS_RUST_DEPS")
        if not selected or not deps:
            raise RuntimeError("Original constraint oracle requires HEPTABAO_RUSTC and HEPTABAO_CONSTRAINTS_RUST_DEPS; build pinned dependencies using this module's CLI")
        self.rustc = Path(selected).resolve()
        deps, dependency_identity = verified_dependencies(deps, self.rustc)
        self.temporary = tempfile.TemporaryDirectory(prefix="heptabao-server-constraints-rust-")
        work = Path(self.temporary.name)
        try:
            auth = (ROOT/"crates/heptabao-server/src/auth.rs").read_bytes()
            acl = (ROOT/"crates/heptabao-server/src/auth_acl.rs").read_bytes()
            wrapping = (ROOT/"crates/heptabao-server/src/auth_acl_wrapping.rs").read_bytes()
            pieces = {
                "validate_path": excerpt(auth,b"fn validate_path(path: &str, pattern: bool)",b"\nfn string_field"),
                "path_matches": excerpt(auth,b"fn path_matches(pattern: &str, path: &str)",b"\n/// Decode JSON without permitting"),
                "normalize_parameter_name": excerpt(auth,b"fn normalize_parameter_name(value: &str)",b"\nfn validate_parameter_values"),
                "acl": acl[:acl.index(b"#[cfg(test)]")],
                "bounds_type": excerpt(wrapping,b"const MAX_DURATION_SECONDS:",b"\npub(super) fn is_zero"),
                "bounds_methods": excerpt(wrapping,b"    pub(super) fn validate(self)",b"\nimpl Principal"),
            }
            # Bounds methods excerpt includes the original closing impl brace.
            composed = (b"struct AuthError; fn bad(_: &str) -> AuthError { AuthError }\n"
                        +pieces["validate_path"]+pieces["path_matches"]+pieces["normalize_parameter_name"]
                        +b"\nmod acl_wrapping { use super::*;\n"+pieces["bounds_type"]
                        +b"impl Bounds {\n"+pieces["bounds_methods"]+b"}\n")
            (work/"auth.rs").write_bytes(composed+b"\nmod acl;\n"+ADAPTER.encode())
            (work/"auth").mkdir()
            (work/"auth/acl.rs").write_bytes(pieces["acl"]+b"\npub(super) fn observe_deep(a:&Value,b:&Value)->bool { parameter_deep_equal(a,b) }\n"
                b"pub(super) fn observe_match(a:&Value,b:&Value)->bool { parameter_value_matches(b,std::slice::from_ref(a)) }\n")
            (work/"main.rs").write_text(MAIN)
            self.executable = work/"oracle"
            run([self.rustc,"--edition=2024","-C","opt-level=2","-A","dead_code",work/"main.rs",
                 "--extern","serde_json="+str(deps/"libserde_json.rlib"),"-L","dependency="+str(deps),"-o",self.executable],timeout=60)
            self.identity = {"rustc":run([self.rustc,"--version"]).strip(),"dependencies":dependency_identity,
                "auth_source_sha256":sha256(auth).hexdigest(),"acl_source_sha256":sha256(acl).hexdigest(),
                "wrapping_source_sha256":sha256(wrapping).hexdigest(),
                "original_excerpts_sha256":{name:sha256(data).hexdigest() for name,data in pieces.items()},
                "original_business_functions_modified":False,"real_serde_json_value":True,
                "policy_parser_included":False,"time_validity_included":False,
                "executable_sha256":sha256(self.executable.read_bytes()).hexdigest()}
        except BaseException:
            self.close()
            raise

    def batch(self,cases):
        rows=[]
        for function,arguments in cases:
            name=function.removeprefix("server_constraints_")
            scalars=arguments[-2:] if name in ("wrapping","evaluate") else [0,0]
            buffers=arguments[:-2] if name in ("wrapping","evaluate") else arguments
            rows.append("\t".join([name,*map(str,scalars),*[bytes(data).hex() for data in buffers]]))
        result=subprocess.run([str(self.executable)],input="\n".join(rows)+"\n",capture_output=True,text=True,timeout=30)
        if result.returncode:
            raise RuntimeError("Original constraint oracle failed: "+result.stderr)
        values=[int(line) for line in result.stdout.splitlines()]
        if len(values)!=len(cases):
            raise RuntimeError("Original constraint oracle incomplete batch")
        return values

    def close(self):
        self.temporary.cleanup()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",required=True,type=Path)
    parser.add_argument("--sources",type=Path)
    parser.add_argument("--source",action="append",default=[],metavar="NAME=PATH")
    parser.add_argument("--fetch",action="store_true")
    parser.add_argument("--rustc",default=os.environ.get("HEPTABAO_RUSTC") or shutil.which("rustc"))
    args=parser.parse_args()
    if not args.rustc:
        parser.error("provide --rustc or HEPTABAO_RUSTC")
    sources={name:args.sources/name for name in PINS} if args.sources else {}
    for override in args.source:
        name,sep,path=override.partition("=")
        if sep!="=" or name not in PINS or not path:
            parser.error("invalid --source override")
        sources[name]=Path(path)
    if set(sources)!=set(PINS):
        parser.error("provide --sources or --source for every dependency")
    build_dependencies(args.output,Path(args.rustc).resolve(),sources,args.fetch)
    print(json.dumps({"status":"PASS","dependencies":str(args.output.resolve())}))


if __name__=="__main__":
    main()

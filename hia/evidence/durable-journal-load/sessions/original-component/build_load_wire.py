"""Compile only the op6 Rust wire against the already qualified original crate."""
from pathlib import Path
from hashlib import sha256
import json, os, stat, subprocess, sys, time, traceback

def digest(raw): return sha256(raw).hexdigest()
def identity(path):
    path=Path(path)
    before=path.lstat()
    if not stat.S_ISREG(before.st_mode): raise ValueError("non-regular input "+str(path))
    h=sha256();size=0
    with path.open("rb") as stream:
        while part:=stream.read(1<<20): h.update(part);size+=len(part)
    after=path.lstat()
    fields=("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns","st_mode","st_nlink")
    if any(getattr(before,k)!=getattr(after,k) for k in fields) or size!=after.st_size:
        raise ValueError("input changed while hashing "+str(path))
    return {"path":str(path),"bytes":size,"sha256":h.hexdigest(),
            "dev":after.st_dev,"inode":after.st_ino,"mtime_ns":after.st_mtime_ns,
            "ctime_ns":after.st_ctime_ns,"mode":stat.S_IMODE(after.st_mode),"nlink":after.st_nlink}
def expected_identity(record):
    actual=identity(record["path"])
    if any(actual[k]!=record[k] for k in ("bytes","sha256")):
        raise ValueError("prior input content changed "+record["path"])
    return actual
def json_pin(record):
    actual=expected_identity(record)
    raw=Path(record["path"]).read_bytes()
    if len(raw)!=actual["bytes"] or digest(raw)!=actual["sha256"]:
        raise ValueError("manifest drift")
    return json.loads(raw),actual
def write_json(path,data):
    with Path(path).open("x") as stream:
        json.dump(data,stream,sort_keys=True,indent=2);stream.write("\n")
def verify_set(records):
    return {name:expected_identity(record) for name,record in sorted(records.items())}
def source_names(root):
    selected={root/"Cargo.toml",root/"Cargo.lock"}
    selected.update((root/"crates").rglob("Cargo.toml"))
    selected.update((root/"crates").rglob("*.rs"))
    return {str(p.relative_to(root)) for p in selected}
def directory_names(records):
    directories=sorted({str(Path(r["path"]).parent) for r in records.values()})
    return {d:sorted(p.name for p in Path(d).iterdir() if p.is_file()) for d in directories}
def portable_file(parent,record):
    relative=Path(record["path"])
    if relative.is_absolute() or ".." in relative.parts: raise ValueError("unsafe portable member")
    path=parent/relative
    for p in (path,*path.parents):
        if p==parent.parent: break
        if p.is_symlink(): raise ValueError("linked portable member")
    actual=identity(path)
    if any(actual[k]!=record[k] for k in ("bytes","sha256")): raise ValueError("portable member mismatch")
    return path,actual

def main():
    payload=json.load(sys.stdin)
    base=Path(payload["output"]);base.mkdir(mode=0o700)
    (base/"tmp").mkdir(mode=0o700)
    wire=base/"journal_load_wire_oracle.rs";wire.write_text(payload["wire"])
    if digest(wire.read_bytes())!=payload["wire_sha256"]: raise ValueError("wire identity")
    original_wire=payload["baseline_wire"].encode()
    reconstructed=wire.read_text().replace(payload["added_block"],"",1).replace(payload["added_helper"],"",1).encode()
    if reconstructed!=original_wire: raise ValueError("prior wire not exactly retained")
    prior_raw=payload["prior_component_receipt"].encode()
    if digest(prior_raw)!="204cc6fb7de9314221d1d38fe4531bc274b8231ac6fcc5a9899c5482801a6485":
        raise ValueError("prior component receipt")
    prior=json.loads(prior_raw)
    if len(original_wire)!=prior["wire"]["bytes"] or digest(original_wire)!=prior["wire"]["sha256"]:
        raise ValueError("baseline op1-through5 wire receipt mismatch")
    baseline_wire_before=expected_identity(prior["wire"])
    (base/"prior-component-receipt.json").write_bytes(prior_raw)
    report={"schema":"heptabao.journal.load-rust-wire-component.v1",
        "status":"RUNNING","new_candidate_full_rust_producer":False,
        "new_original_regression_run":False,"native_application_changed":False,
        "scope":"New op6 public load wire compiled against the complete previously qualified original Rust crate; op1-through5 and every original backend body unchanged; no new full producer qualification claimed.",
        "wire":identity(wire),"component_builder":identity(Path(__file__).absolute()),"old_wire_recoverable_exact":True,
        "baseline_wire_sha256":digest(original_wire),
        "wire_limits":{"each_artifact_bytes":64<<20,"all_artifact_bytes":192<<20,
            "successful_reply_payload_bytes_maximum":24+(192<<20),
            "successful_reply_wire_bytes_maximum":40+(192<<20),
            "empty_artifacts_allowed":True,"op6_zero_fields_required":True,
            "public_original_load_called":True,"op1_through5_unchanged":True,
            "malformed_ack_then_exit":64,"method_error_retains_backend_owner":True}}
    started=time.monotonic();failure=None
    try:
        producer,producer_before=json_pin(prior["original_producer_identity"])
        manifest,manifest_before=json_pin(prior["original_producer_manifest"])
        sources,source_manifest=json_pin(prior["original_source_before"])
        dependencies,dependency_manifest=json_pin(prior["all_dependency_identity_before"])
        if len(sources)!=1254 or len(dependencies)!=156: raise ValueError("original closure count")
        if producer["status"]!="ORIGINAL_RUST_METHODS_COMPILED_AND_REGRESSIONS_PASSED":
            raise ValueError("prior original producer failed")
        if producer["original_backend_tests_passed"]!=3 or not producer["original_prefix_exact"]:
            raise ValueError("prior full crate evidence incomplete")
        if manifest["checkout"]!=prior["original_checkout"]: raise ValueError("old checkout mismatch")
        portable=Path(prior["original_producer_manifest"]["path"]).parent
        producer_path,_=portable_file(portable,manifest["producer_identity"])
        if producer_path!=Path(prior["original_producer_identity"]["path"]):
            raise ValueError("producer identity redirects")
        compact={name:{"bytes":r["bytes"],"sha256":r["sha256"]} for name,r in sources.items()}
        if compact!=producer["original_source_identities"]: raise ValueError("original source selection changed")
        root=Path(producer["original_source"])
        if source_names(root)!=set(sources): raise ValueError("original source path set changed")
        before_sources=verify_set(sources)
        before_dependencies=verify_set(dependencies);directory_before=directory_names(dependencies)
        write_json(base/"source-before.json",before_sources)
        write_json(base/"dependencies-before.json",before_dependencies)
        original_backend=(root/"crates/heptabao-durable-service/src/backend.rs").read_bytes()
        expected_bridge=b"\n// Test-only observation bridge; the original backend above is unchanged.\nimpl FileBackend {\n    pub fn journal_oracle_read(&self) -> Result<Vec<u8>, BackendError> {\n        self.read_artifact(JOURNAL_LEAF)\n    }\n}\n"
        if producer["appended_test_bridge"].encode()!=expected_bridge:
            raise ValueError("original observation bridge changed")
        compiled_backend,compiled_backend_before=portable_file(portable,manifest["artifacts"]["compiled_backend"])
        if compiled_backend.read_bytes()!=original_backend+expected_bridge:
            raise ValueError("original compiled backend body changed")
        rlib=Path(prior["rlib"]["path"]);rlib_before=expected_identity(prior["rlib"])
        if any(rlib_before[k]!=producer["rlib"][k] for k in ("bytes","sha256")):
            raise ValueError("rlib not bound to complete original producer")
        rustc=Path(prior["rustc"]["path"]);rustc_before=expected_identity(prior["rustc"])
        version=subprocess.check_output([str(rustc),"--version"],text=True,timeout=5)
        verbose=subprocess.check_output([str(rustc),"-vV"],text=True,timeout=5)
        if version!="rustc 1.98.0 (88d9e12ae 2026-08-18)\n" or verbose!=producer["rustc_verbose_version"]:
            raise ValueError("Rust 1.98 identity mismatch")
        git={name:subprocess.check_output(["git","-C",str(root),"rev-parse",ref],text=True,timeout=10).strip()
             for name,ref in (("commit","HEAD"),("tree","HEAD^{tree}"))}
        if git!=manifest["checkout"]: raise ValueError("prior source checkout identity mismatch")
        git_dirty=subprocess.check_output(["git","-C",str(root),"status","--porcelain"],text=True,timeout=10)
        output=base/"durable-journal-load-rust-oracle"
        command=[str(rustc),"--edition=2024",str(wire),"-L","dependency="+str(rlib.parent),
                 "--extern","heptabao_durable_service="+str(rlib),"-o",str(output)]
        environment={"PATH":"/usr/bin:/bin","LC_ALL":"C","TMPDIR":str(base/"tmp"),
                     "PYTHONDONTWRITEBYTECODE":"1"}
        begin=time.monotonic()
        result=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                              timeout=30,env=environment)
        (base/"rustc.stdout").write_bytes(result.stdout);(base/"rustc.stderr").write_bytes(result.stderr)
        report.update(compile_argv=command,compile_environment=environment,
            compile_returncode=result.returncode,compile_seconds=time.monotonic()-begin,
            stdout=identity(base/"rustc.stdout"),stderr=identity(base/"rustc.stderr"))
        if result.returncode!=0: raise RuntimeError("op6 wire compilation failed")
        after_sources=verify_set(sources);after_dependencies=verify_set(dependencies)
        if after_sources!=before_sources or after_dependencies!=before_dependencies:
            raise ValueError("original source/dependency identity changed across compilation")
        if source_names(root)!=set(sources) or directory_names(dependencies)!=directory_before:
            raise ValueError("original source/dependency path set changed")
        if identity(prior["original_producer_identity"]["path"])!=producer_before:
            raise ValueError("old producer changed")
        if identity(prior["original_producer_manifest"]["path"])!=manifest_before:
            raise ValueError("old manifest changed")
        if identity(compiled_backend)!=compiled_backend_before or identity(rlib)!=rlib_before:
            raise ValueError("old compiled original artifacts changed")
        if identity(wire)!=report["wire"]: raise ValueError("wire drift")
        if identity(prior["wire"]["path"])!=baseline_wire_before: raise ValueError("old op1-through5 wire changed")
        if identity(Path(__file__).absolute())!=report["component_builder"]: raise ValueError("component builder drift")
        write_json(base/"source-after.json",after_sources)
        write_json(base/"dependencies-after.json",after_dependencies)
        report.update(status="COMPONENT_COMPILED",executable=identity(output),
            original_producer_identity=producer_before,original_producer_manifest=manifest_before,
            original_checkout=git,original_checkout_porcelain=git_dirty,
            original_backend_sha256=digest(original_backend),
            compiled_backend=compiled_backend_before,compiled_backend_original_plus_observer_exact=True,
            rlib=rlib_before,rustc=rustc_before,rustc_verbose_version=verbose,
            original_source_file_count=len(sources),dependency_file_count=len(dependencies),
            dependency_byte_sum=sum(v["bytes"] for v in before_dependencies.values()),
            original_source_before=identity(base/"source-before.json"),
            original_source_after=identity(base/"source-after.json"),
            all_dependency_identity_before=identity(base/"dependencies-before.json"),
            all_dependency_identity_after=identity(base/"dependencies-after.json"),
            original_source_unchanged=True,dependency_identities_unchanged=True,
            dependency_path_set_unchanged=True,old_producer_unchanged=True,old_manifest_unchanged=True,
            original_regression_result_reused=3,wire_unchanged=True,
            baseline_source_manifest=source_manifest,baseline_dependency_manifest=dependency_manifest)
    except BaseException as error:
        failure=error;report.update(status="FAIL",error=repr(error),traceback=traceback.format_exc())
    finally:
        report["total_seconds"]=time.monotonic()-started
        write_json(base/"component-receipt.json",report)
        print(json.dumps({"status":report["status"],"receipt":identity(base/"component-receipt.json"),
            "executable":report.get("executable"),"error":report.get("error")},sort_keys=True),flush=True)
    return 1 if failure else 0

if __name__=="__main__": raise SystemExit(main())

import pathlib,zipfile,json,hashlib,subprocess,struct,collections,re,tomllib,fnmatch,posixpath,traceback,time
ROOT=pathlib.Path("/home/qq/heptabao-hia-3e83c36015e7-20261214/ci-python312-1e085-artifact-audit-v1")
APP=pathlib.Path("/home/qq/heptabao-hia-3e83c36015e7-20261214/offline-create-new-integration-v1/HeptaBao")
HEPTA=pathlib.Path("/home/qq/heptabao-hia-3e83c36015e7-20261214/typed-feature-qualified/Hepta")
COMMIT="1e0858aaf0fae0c1685777a76b6328cf621d95ce"; TREE="e35418f145ee8df16a3a5dfb210bdbbb34c1023f"
HC="a4b61a87fb59eaa432f2aa37f43209624c90f853"; HT="acda5cbd4f810bdc873046e64c01a0749634583b"
COMPILER="31d464eb02a3ae42ddbefdacad0a9aa78a09a291aee3d43021665340b2e474f9"
REPORT_ROOT="/home/runner/work/_temp/heptabao-hia-reports/"
APP_ROOT="/home/runner/work/HeptaBao/HeptaBao/"
EXPECTED={"producer":(8851075,"803bb2c6e60ae3e74aca233dcf0e1fb485f31985dd6ad25e8ec91dca6fb3d221"),"consumer":(115467213,"1d0123b9a288b5182b70c737ec73423a40109891fb2017a3c6d084c0979d1757")}
CHECKS=[]; DETAILS={}
def ck(value,label):
 if not value:raise AssertionError(label)
 CHECKS.append(label)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def dump(name,obj):
 raw=(json.dumps(obj,sort_keys=True,indent=2)+"\n").encode()
 with (ROOT/name).open("xb") as f:f.write(raw)
 return {"path":name,"bytes":len(raw),"sha256":sha(raw)}
def git(repo,*args):return subprocess.check_output(["git","-C",str(repo),*args])
def tree_files(repo,commit):
 result={}
 for line in git(repo,"ls-tree","-r","-z",commit).split(b"\0"):
  if not line:continue
  meta,path=line.split(b"\t",1);mode,kind,oid=meta.decode().split()
  if kind=="blob":result[path.decode()]={"mode":mode,"git_blob":oid}
 return result
class Reader:
 def __init__(self,repo,tree):self.tree=tree;self.cache={};self.p=subprocess.Popen(["git","-C",str(repo),"cat-file","--batch"],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 def read(self,path,retain=True):
  if path in self.cache:return self.cache[path]
  oid=self.tree[path]["git_blob"];self.p.stdin.write((oid+"\n").encode());self.p.stdin.flush()
  parts=self.p.stdout.readline().decode().strip().split();ck(len(parts)==3 and parts[0]==oid and parts[1]=="blob","git object header "+path)
  n=int(parts[2]);raw=self.p.stdout.read(n);ck(len(raw)==n and self.p.stdout.read(1)==b"\n","git object framing "+path)
  ck(hashlib.sha1(b"blob "+str(n).encode()+b"\0"+raw).hexdigest()==oid,"git object identity "+path)
  if retain:self.cache[path]=raw
  return raw
 def close(self):
  self.p.stdin.close();ck(self.p.wait(timeout=15)==0,"git batch exit");ck(self.p.stderr.read()==b"","git batch stderr")
def descriptor(raw,d,label):
 ck(len(raw)==d["bytes"] and sha(raw)==d["sha256"],label)
def elf(raw,kind,label):
 ck(raw[:6]==b"\x7fELF\x02\x01",label+" ELF64LE")
 h=struct.unpack_from("<16sHHIQQQIHHHHHH",raw)
 ck(h[1]==kind and h[2]==62,label+" kind/machine")
 ph=[struct.unpack_from("<IIQQQQQQ",raw,h[5]+i*h[9]) for i in range(h[10])]
 ck(all(not (p[1]&1 and p[1]&2) for p in ph),label+" no WX")
 ck(all(p[0]!=3 for p in ph),label+" no interpreter")
 if kind==2:
  ck(all(p[0]!=2 for p in ph),label+" no dynamic loader")
  ck(any(p[0]==1 and p[1]&1 and p[3]<=h[4]<p[3]+p[6] for p in ph),label+" entry in executable load")
  ck(any(p[0]==0x6474e551 and not p[1]&1 for p in ph),label+" non-executable stack")
 return {"type":kind,"machine":h[2],"entry":h[4],"program_headers":[{"type":p[0],"flags":p[1]} for p in ph]}
def rel_report(path):
 ck(path.startswith(REPORT_ROOT),"report path below artifact root")
 return path[len(REPORT_ROOT):]
def rel_app(path):
 if path.startswith(APP_ROOT):return path[len(APP_ROOT):]
 ck(not path.startswith("/") and ".." not in pathlib.PurePosixPath(path).parts,"application relative path")
 return path
def main():
 started=time.monotonic()
 archive_stats={};members={}
 for role,(want_size,want_sha) in EXPECTED.items():
  p=ROOT/(role+".zip");raw=p.read_bytes();ck(len(raw)==want_size and sha(raw)==want_sha,role+" whole ZIP identity");del raw
  archive_stats[role]=(p.stat().st_size,p.stat().st_mtime_ns)
  with zipfile.ZipFile(p) as z:
   ck(z.testzip() is None,role+" full CRC")
   names=z.namelist();ck(len(names)==len(set(names)),role+" unique archive paths")
   rows={}
   for info in z.infolist():
    ck(not info.filename.startswith("/") and ".." not in pathlib.PurePosixPath(info.filename).parts,role+" member path "+info.filename)
    h=hashlib.sha256();n=0
    with z.open(info) as f:
     while True:
      b=f.read(1048576)
      if not b:break
      h.update(b);n+=len(b)
    ck(n==info.file_size,role+" member bytes "+info.filename)
    rows[info.filename]={"bytes":n,"sha256":h.hexdigest(),"crc32":info.CRC}
   members[role]=rows
 member_receipt=dump("audit-v3-member-identities.json",members)
 app_before={"head":git(APP,"rev-parse","HEAD").decode().strip(),"status":git(APP,"status","--porcelain=v1").decode()}
 ck(app_before=={"head":"79b533f09156fccae5c84d5880c50c1f55ad1e45","status":""},"existing checkout remains clean and unchanged")
 ck(git(APP,"rev-parse",COMMIT+"^{tree}").decode().strip()==TREE,"candidate exact Git tree")
 ck(git(HEPTA,"rev-parse",HC+"^{tree}").decode().strip()==HT,"compiler exact Git tree")
 at=tree_files(APP,COMMIT);ht=tree_files(HEPTA,HC);ar=Reader(APP,at);hr=Reader(HEPTA,ht)
 with zipfile.ZipFile(ROOT/"consumer.zip") as z,zipfile.ZipFile(ROOT/"producer.zip") as pz:
  q=json.loads(z.read("qualification.json"));cold=json.loads(z.read("bootstrap/cold.json"));nested=json.loads(z.read("bootstrap/cold.cold/qualification.json"))
  ck(q["source_commit"]==COMMIT and q["source_tree"]==TREE and q["hepta_commit"]==HC,"qualification commits and tree")
  ck(q["complete_suite"] is True and q["result"]=="PASS" and q["tests_run"]==1004,"complete 1004 qualification")
  ck(q["python"].startswith("3.12.16 "),"actual Python 3.12.16")
  ck(q["source_dirty"] is False and q["source_unchanged_during_run"] is True,"qualification source postchecks")
  ck(all(q[k]==0 for k in ("errors","failures","skipped","expected_failures","unexpected_successes")),"zero qualification failure/skip counters")
  ck(q["whole_rewrite_complete"] is False and q["production_entrypoint_migrated"] is False,"qualification scope not overstated")
  source_facts={}
  for path,want in q["source_files"].items():
   ck(path in at,"application source exists in Git tree "+path)
   raw=ar.read(path);ck(sha(raw)==want,"application source SHA "+path)
   source_facts[path]={"bytes":len(raw),"sha256":want,**at[path]}
  ck(len(source_facts)==1588,"1588 application Git source bindings")
  cold_facts={}
  ck(cold["source_manifest"]==nested["source_manifest"],"cold outer/nested complete source equality")
  for path,want in cold["source_manifest"].items():
   ck(path in ht,"compiler source exists in Git tree "+path)
   raw=hr.read(path,False);ck(sha(raw)==want,"compiler source SHA "+path)
   cold_facts[path]={"bytes":len(raw),"sha256":want,**ht[path]}
  ck(len(cold_facts)==1151,"1151 canonical compiler sources")
  canonical_receipt=dump("audit-v3-canonical-source-identities.json",{"application_commit":COMMIT,"application_tree":TREE,"application":source_facts,"compiler_commit":HC,"compiler_tree":HT,"compiler":cold_facts})
  ck(cold["status"]=="COLD_SELFHOST_REPLAY_PASS" and cold["returncode"]==0,"cold replay pass")
  ck(cold["qualification_wall_limit_seconds"]==180 and cold["cleanup_wall_limit_seconds"]==3 and cold["wall_elapsed_ns"]<=180000000000,"cold 180 second budget unchanged")
  ck(len(cold["checks"])==11 and all(v is True for v in cold["checks"].values()),"11 complete cold postchecks")
  ck(nested["status"]=="SELF_HOSTED_FIXED_CORE_PASS" and len(nested["checks"])==5149 and all(v is True for v in nested["checks"].values()),"5149 complete nested checks")
  nh=sha(z.read("bootstrap/cold.cold/qualification.json"));ck(nh==cold["nested_report_sha256"]==sha(z.read("bootstrap/nested-qualification.json")),"both complete nested reports match cold binding")
  owner=cold["process_owner"];clean=owner["cleanup"]
  ck(owner["status"]=="OWNED_PROCESS_COMPLETED" and owner["returncode"]==0 and owner["supervisor_returncode"]==0 and owner["timed_out"] is False and owner["exit_observed_before_deadline"] is True,"cold owned-process exit and deadline")
  ck(clean["complete"] is True and clean["observed_echild"] is True and clean["leader_reaped"] is True and clean["remaining_direct_children"]==[] and clean["errors"]==[] and clean["deadline_exceeded"] is False,"cold process cleanup complete")
  ck(owner["receipt_sha256"]==members["consumer"]["bootstrap/cold.cold/process-owner.json"]["sha256"],"cold original process receipt binding")
  ck(owner["request_sha256"]==members["consumer"]["bootstrap/cold.cold/process-owner.json.request.json"]["sha256"],"cold original process request binding")
  generations=[]
  for row in nested["generations"]+nested["modified_generations"]:
   name=rel_report(row["produced_image"]);f=members["consumer"][name]
   ck(f["bytes"]==row["produced_bytes"] and f["sha256"]==row["produced_sha256"],"cold generation retained image "+row["case"])
   ck(row["abi_status"]==0 and row["source_unchanged"] is True and row["forbidden_compiler_modules_loaded"]==[],"cold generation native custody "+row["case"])
   generations.append({"case":row["case"],"path":name,"bytes":f["bytes"],"sha256":f["sha256"]})
  ck(cold["generation_sha256"]==[COMPILER]*3 and [g["produced_sha256"] for g in nested["generations"]]==[COMPILER]*3,"B1 B2 B3 exact compiler")
  ck(cold["modified_generation_sha256"]==[g["produced_sha256"] for g in nested["modified_generations"]],"modified generation full chain binding")
  ck(members["consumer"]["bootstrap/compiler.bin"]["sha256"]==COMPILER,"selected compiler exact B3")
  test_ids=q["selected_test_ids"];obs=q["test_observations"]
  ck(len(test_ids)==len(set(test_ids))==1004 and len(obs)==1004 and all(o["status"]=="pass" for o in obs),"1004 unique successful selected tests")
  ck(set(test_ids)=={o["test"] for o in obs},"selected IDs equal actual observation IDs")
  module_facts=[];module_ids=[];counts=collections.Counter()
  ck(len(q["module_runs"])==86,"86 module receipts")
  for row in q["module_runs"]:
   name=rel_report(row["report"]);logname=rel_report(row["log"]);mr=z.read(name);log=z.read(logname);m=json.loads(mr)
   ck(sha(mr)==row["report_sha256"] and sha(log)==row["log_sha256"],"module report and log exact "+row["test_file"])
   ck(row["returncode"]==0 and row["result"]=="PASS" and row["temporary_directory_removed"] is True,"module exit and directory cleanup "+row["test_file"])
   ck(row["tests_run"]==row["expected_tests"]==m["tests_run"]==len(m["test_observations"])==len(m["selected_test_ids"]),"module expected and observed test counts "+row["test_file"])
   ck(m["test_file"]==row["test_file"] and m["result"]=="PASS" and m["execution_mode"]=="isolated-module" and m["worker_parent_guard"] is True,"module identity and parent guard "+row["test_file"])
   ck(m["source_commit"]==COMMIT and m["source_tree"]==TREE and m["hepta_commit"]==HC and m["source_files"]==q["source_files"],"module complete source custody "+row["test_file"])
   ck(m["source_unchanged_during_run"] is True and m["source_dirty"] is False and all(m[k]==0 for k in ("errors","failures","skipped","expected_failures","unexpected_successes")),"module postchecks "+row["test_file"])
   ck(all(o["status"]=="pass" for o in m["test_observations"]) and {o["test"] for o in m["test_observations"]}==set(m["selected_test_ids"]),"module observed IDs "+row["test_file"])
   ck(sum(m["native_calls_returned"].values())==m["total_native_calls_returned"],"module native count balance "+row["test_file"])
   ck(re.search(rb"Ran "+str(row["tests_run"]).encode()+rb" tests? in ",log) is not None and b"\nOK\n" in log,"actual unittest log PASS "+row["test_file"])
   module_ids.extend(m["selected_test_ids"]);counts.update(m["native_calls_returned"])
   module_facts.append({"test_file":row["test_file"],"tests":row["tests_run"],"native_calls":m["total_native_calls_returned"],"report_sha256":row["report_sha256"],"log_sha256":row["log_sha256"],"source_postcheck":True,"temporary_directory_removed":True})
  ck(len(module_ids)==len(set(module_ids))==1004 and set(module_ids)==set(test_ids),"86 modules cover exactly all 1004 IDs")
  ck(dict(counts)==q["native_calls_returned"] and sum(counts.values())==q["total_native_calls_returned"]==446173,"446173 actual returned calls reconcile across every module")
  module_receipt=dump("audit-v3-module-identities.json",module_facts)
  native=json.loads(z.read("native/build.json"));project=json.loads(ar.read("hia/project.json"))
  ck(native["source_commit"]==COMMIT and native["source_tree"]==TREE and native["hepta_commit"]==HC and native["source_dirty"] is False and native["source_unchanged_during_build"] is True,"native final build source and postchecks")
  ck(len(native["modules"])==40 and {m["module"] for m in native["modules"]}==set(project["modules"]),"40 final native modules equal project inventory")
  ck(native["manifest_sha256"]==sha(ar.read("hia/project.json")),"native project manifest binding")
  final_libs=[]
  for m in native["modules"]:
   name="native/"+m["artifact"];raw=z.read(name);rec=m["receipt"]
   ck(len(raw)==rec["artifact_bytes"] and sha(raw)==rec["artifact_sha256"],"final shared artifact "+m["module"])
   ck(rec["ok"] is True and rec["core_sha256"]==m["core_sha256"] and rec["claims"]["direct_machine_code"] is True and rec["claims"]["fallback_used"] is False,"final shared direct-code receipt "+m["module"])
   ck(m["public_api"]==project["modules"][m["module"]]["exports"],"final shared public API "+m["module"])
   for s in m["sources"]:descriptor(ar.read(rel_app(s["path"])),s,"final shared source "+m["module"]+"/"+s["path"])
   final_libs.append({"module":m["module"],"path":name,"bytes":len(raw),"sha256":sha(raw),"elf":elf(raw,3,name),"build_receipt_executes_binary":False})
  ck({f["path"] for f in final_libs}=={n for n in z.namelist() if n.startswith("native/") and n.endswith(".so")},"all and only 40 final shared objects")
  finals=[("cli","heptabao-kernel"),("json-cli","heptabao-json"),("json-cli-lastwins","heptabao-json-lastwins"),("recovery-cli","heptabao-recovery"),("handle-cli","heptabao-handle"),("journal-cli","heptabao-journal")]
  final_elves=[];artifact_bindings=0;cold_sha=sha(z.read("bootstrap/cold.json"))
  for directory,filename in finals:
   br=z.read(directory+"/build.json");b=json.loads(br);raw=z.read(directory+"/"+filename)
   descriptor(raw,b["executable"],"final standalone executable "+directory)
   ck(b["compiler_sha256"]==COMPILER and b["cold_report_sha256"]==cold_sha,"final standalone matching cold "+directory)
   tc=b.get("toolchain_commit",b.get("toolchain",{}).get("commit"));ck(tc==HC,"final standalone toolchain "+directory)
   for s in b.get("application_sources",[])+b.get("build_scripts",[]):descriptor(ar.read(rel_app(s["path"])),s,"final standalone source "+directory+"/"+s["path"])
   for path,s in b.get("application_inputs",{}).items():descriptor(ar.read(rel_app(path)),s,"final standalone input "+directory+"/"+path)
   for key in ("complete_cold_sources","complete_cold_source_manifest"):
    if key in b:ck(b[key]==cold["source_manifest"],"final complete cold sources "+directory)
   for path,d in b.get("artifacts",{}).items():
    f=members["consumer"][directory+"/"+path];ck(f["bytes"]==d["bytes"] and f["sha256"]==d["sha256"],"final retained artifact "+directory+"/"+path);artifact_bindings+=1
   if "linked_assembly_sha256" in b:ck(members["consumer"][directory+"/program.hepta"]["sha256"]==b["linked_assembly_sha256"],"final linked assembly "+directory)
   final_elves.append({"path":directory+"/"+filename,"bytes":len(raw),"sha256":sha(raw),"build_sha256":sha(br),"elf":elf(raw,2,directory),"matching_cold":True})
  pm=json.loads(pz.read("portable-manifest.json"));prep=json.loads(pz.read("preparation.json"));producer=json.loads(pz.read("producer-identity.json"))
  manifest_sha=sha(pz.read("portable-manifest.json"));producer_sha=sha(pz.read("producer-identity.json"))
  ck(manifest_sha=="e09eec78a524a2512e867e5be84d01c87f36d00936ffe4dc0c55e37e89b83f9a","producer expected manifest")
  ck(pm["checkout"]=={"commit":COMMIT,"tree":TREE} and pm["producer_identity_rewritten"] is False and pm["paths_relocated"] is True,"producer exact source and original identity")
  ck(len(pz.namelist())==12 and all(z.read("journal-oracle/"+n)==pz.read(n) for n in pz.namelist()),"all 12 producer members byte identical in consumer")
  for d in list(pm["artifacts"].values())+pm["command_logs"]+[pm["producer_identity"]]:descriptor(pz.read(d["path"]),d,"producer manifest member "+d["path"])
  descriptor(ar.read(pm["preparer"]["path"]),pm["preparer"],"producer canonical preparer")
  ck(prep["status"]=="PASS" and prep["returncode"]==0 and prep["original_backend_tests_passed"]==3 and prep["original_source_file_count"]==1254 and prep["manifest_sha256"]==manifest_sha,"producer actual preparation result")
  ck(len(producer["original_source_identities"])==1254,"complete producer original source count")
  for path,d in producer["original_source_identities"].items():descriptor(ar.read(path),d,"producer canonical original source "+path)
  original=ar.read("crates/heptabao-durable-service/src/backend.rs")
  ck(sha(original)==producer["original_backend_sha256"] and producer["original_prefix_exact"] is True,"canonical original backend identity")
  ck(pz.read("original-backend-with-observation-bridge.rs")==original+producer["appended_test_bridge"].encode(),"only declared observation bridge appended")
  for key in ("builder","wire_adapter"):
   d=pm["artifacts"][key];candidates=[path for path,v in q["source_files"].items() if v==d["sha256"]];ck(bool(candidates),"producer source bound to candidate "+key)
   ck(any(ar.read(path)==pz.read(d["path"]) for path in candidates),"producer source exact bytes "+key)
  ck(all(c["returncode"]==0 for c in producer["commands"]) and producer["original_backend_tests_passed"]==3,"all producer commands and original tests pass")
  ck(b"3 passed; 0 failed; 0 ignored" in pz.read("original-command-2.log"),"actual original backend test log")
  observed=[]
  for o in q["standalone_execution_observations"]:
   ck(set(o.get("selected_test_ids",[])).issubset(set(test_ids)),"standalone selected IDs in full suite")
   if "rust_oracle_manifest_sha256" in o:
    ident=o["rust_oracle_identity"]
    ck(o["rust_oracle_manifest_sha256"]==manifest_sha and ident["producer_identity_sha256"]==producer_sha and ident["producer"]==producer,"journal session exact original producer binding")
    if "build_and_source_observation" in o:
     bo=o["build_and_source_observation"];ck(bo["source_and_executables_unchanged"] is True and bo["final_native_and_original_oracle_binding_verified"] is True,"journal final executable/source postchecks")
    observed.append({"schema":o["schema"],"profile":o.get("profile","durable-journal"),"counts":o["counts"],"producer_identity_sha256":producer_sha})
  ck(len(observed)==3,"all three original journal session profiles bind producer")
  inv=json.loads(z.read("inventory.json"));cargo=tomllib.loads(ar.read("Cargo.toml").decode());manifest_paths=[p for p in at if p.endswith("/Cargo.toml")]
  workspace=[]
  for pattern in cargo["workspace"]["members"]:
   workspace.extend(p[:-11] for p in manifest_paths if fnmatch.fnmatchcase(p[:-11],pattern))
  ck(len(workspace)==len(set(workspace))==53,"canonical workspace membership")
  manifests={p:tomllib.loads(ar.read(p+"/Cargo.toml").decode()) for p in workspace}
  packages={p:m["package"]["name"] for p,m in manifests.items()};graph={name:set() for name in packages.values()}
  for path,data in manifests.items():
   tables=[data.get("dependencies",{})]+[t.get("dependencies",{}) for t in data.get("target",{}).values()]
   for table in tables:
    for name,spec in table.items():
     if not isinstance(spec,dict):continue
     base=path
     if spec.get("workspace"):spec=cargo["workspace"].get("dependencies",{}).get(name,{});base=""
     if isinstance(spec,dict) and "path" in spec:
      target=posixpath.normpath(posixpath.join(base,spec["path"]))
      if target in packages:graph[packages[path]].add(packages[target])
  runtime=set();pending=["heptabao-server"]
  while pending:
   name=pending.pop()
   if name not in runtime:runtime.add(name);pending.extend(graph[name]-runtime)
  ck(len(runtime)==inv["primary_server_dependency_crates"]==12,"canonical primary server dependency closure")
  kernels={};profiles=[];hia_sources=set()
  for name,item in project["modules"].items():
   kernels.setdefault(item["legacy_crate"],[]).append(name);hia_sources.update(item["sources"])
   profiles.append({"module":name,"legacy_crate":item["legacy_crate"],"status":item["status"],"public_exports":item["exports"],"remaining":item["remaining"]})
  for e in project["executables"].values():hia_sources.update(e["sources"])
  crates=[]
  for member in sorted(workspace):
   paths=sorted((p for p in at if p.startswith(member+"/") and p.endswith(".rs")),key=lambda p:pathlib.PurePosixPath(p).parts);h=hashlib.sha256()
   for path in paths:h.update(path.encode()+b"\0"+ar.read(path)+b"\0")
   name=packages[member];crates.append({"crate":name,"path":member,"rust_files":len(paths),"rust_lines":sum(len(ar.read(p).splitlines()) for p in paths),"source_sha256":h.hexdigest(),"native_kernels":sorted(kernels.get(name,[])),"in_primary_server_dependency_closure":name in runtime,"crate_replaced":False,"production_integration_verified":False})
  ck(crates==inv["crates"],"all 53 per-crate canonical source digests and line counts")
  ck(inv["legacy_rust_files"]==sum(c["rust_files"] for c in crates)==1199 and inv["legacy_rust_lines_including_tests"]==sum(c["rust_lines"] for c in crates)==711903,"complete retained Rust denominator")
  ck(inv["native_profiles"]==profiles and inv["standalone_entrypoints"]==project["executables"],"inventory exact module and executable profiles")
  ck(len(hia_sources)==inv["native_hia_source_files"]==53,"inventory exact HIA source count")
  ck(sum(len(ar.read(p).splitlines()) for p in hia_sources)==inv["native_hia_source_lines"]==74492,"inventory exact HIA source lines")
  ck(sum(len(re.findall(rb"^fn ",ar.read(p),re.M)) for p in hia_sources)==inv["native_hia_function_definitions"]==921,"inventory exact HIA function count")
  ext=collections.Counter(pathlib.PurePosixPath(p).suffix for p in at if p.startswith(("clients/","bootstrap/","tools/")) and pathlib.PurePosixPath(p).suffix in {".py",".go",".java",".js",".mjs",".sql",".rs",".c",".h"})
  ck(dict(ext)==inv["client_bootstrap_tool_source_files_by_suffix"],"inventory complete client/bootstrap/tool suffix counts")
  ck(inv["rewrite_complete"] is False and inv["production_entrypoint_migrated"] is False and inv["whole_crates_replaced"]==0 and len(inv["open_completion_gates"])==9,"inventory scope and open completion gates preserved")
  final_receipt=dump("audit-v3-final-artifacts.json",{"shared_libraries":final_libs,"standalone_executables":final_elves,"retained_artifact_bindings":artifact_bindings,"journal_producer_bindings":observed,"inventory_sha256":members["consumer"]["inventory.json"]["sha256"]})
 ar.close();hr.close()
 app_after={"head":git(APP,"rev-parse","HEAD").decode().strip(),"status":git(APP,"status","--porcelain=v1").decode()}
 ck(app_before==app_after,"existing checkout immutable throughout audit")
 for role in EXPECTED:
  p=ROOT/(role+".zip");ck((p.stat().st_size,p.stat().st_mtime_ns)==archive_stats[role] and sha(p.read_bytes())==EXPECTED[role][1],role+" archive final rehash")
 receipt={"schema":"heptabao.ci-python312-complete-artifact-audit.v1","status":"PASS","run_id":49414923990,"source_commit":COMMIT,"source_tree":TREE,"compiler_commit":HC,"python":"3.12.16","qualification_sha256":members["consumer"]["qualification.json"]["sha256"],"application_sources":1588,"compiler_sources":1151,"modules":86,"tests":1004,"native_calls_returned":446173,"cold_checks":5149,"cold_postchecks":11,"cold_wall_seconds":cold["wall_elapsed_ns"]/1e9,"cold_wall_limit_seconds":180,"cleanup_wall_limit_seconds":3,"shared_libraries":40,"standalone_executables":6,"all_producer_members_copied_exactly":12,"producer_manifest_sha256":manifest_sha,"producer_identity_sha256":producer_sha,"producer_original_sources":1254,"original_backend_tests":3,"inventory_workspace_crates":53,"inventory_legacy_rust_files":1199,"inventory_legacy_rust_lines":711903,"whole_rewrite_complete":False,"production_entrypoint_migrated":False,"full_product_rust_qualification_claimed":False,"tests_reexecuted":False,"auditor_setup_attempt":{"job_id":"1a276e911bb-10ced-1b797","exit_code":1,"reason":"Versioned auditor used a nonexistent input directory due to filename substitution; failed before reading archives. Input directory corrected; artifact bytes unchanged."},"previous_audit":{"job_id":"1a276e69296-10ced-1b76d","exit_code":1,"reason":"Independent audit used string ordering for per-crate digests; original inventory orders pathlib components. Four digests differed by order only. Dedicated diagnostic verified all 53 with original semantics; only audit sort key changed."},"existing_checkout_unchanged":True,"artifacts":{role:{"bytes":x[0],"sha256":x[1]} for role,x in EXPECTED.items()},"witnesses":[member_receipt,canonical_receipt,module_receipt,final_receipt],"checks_passed":len(CHECKS),"elapsed_seconds":time.monotonic()-started,"limitations":["This audits immutable native CI artifacts and recorded original-oracle results; it does not rerun tests or qualify the whole Rust product.","Shared final build receipts describe code emission; execution counts come only from the bound 1004-test qualification.","Compiler process cleanup proves observed final ECHILD and recorded cleanup, not a complete historical descendant inventory."]}
 result=dump("audit-v3-result.json",receipt)
 dump("audit-v3-checks.json",CHECKS)
 print(json.dumps({**receipt,"result_file":result}),flush=True)
try:main()
except Exception as exc:
 failure={"schema":"heptabao.ci-python312-artifact-audit-failure.v1","status":"FAIL","error_type":type(exc).__name__,"error":str(exc),"checks_passed":len(CHECKS),"last_checks":CHECKS[-5:]}
 (ROOT/"audit-v3-failure.json").write_text(json.dumps(failure,sort_keys=True,indent=2)+"\n")
 print(json.dumps(failure),flush=True);traceback.print_exc();raise SystemExit(1)

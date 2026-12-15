"""Check restore_profile source objects and exact regeneration before publication."""
from pathlib import Path
from hashlib import sha256, sha1
import ast, importlib.util, json, re, sys
BASE=Path('/workspace/scratch/3e83c36015e7')
OUT=BASE/'root_profile_work/hia/evidence/durable-journal-restore-profile'
def sha(raw):return sha256(raw).hexdigest()
def blob(raw):return sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
p=json.loads((BASE/'restore_profile_policy_work/restore-profile-policy-handoff.json').read_text())
t=json.loads((BASE/'restore_profile_work/transport-handoff-v1.json').read_text())
entries=[];verified=[];sources={}
for entry in p['entries']:
 path=Path(entry['local']);raw=path.read_bytes()
 assert len(raw)==entry['bytes'] and sha(raw)==entry['sha256'] and blob(raw)==entry['sha'],entry['path']
 entries.append({k:entry[k] for k in ('path','mode','type','sha')})
 verified.append({'path':entry['path'],'local':str(path),'bytes':len(raw),'sha256':sha(raw),'git_blob':blob(raw)})
 if entry['path'] in p['source_files']:sources[entry['path']]=path
for group in ('sources','evidence'):
 for target,meta in t[group].items():
  candidates=[BASE/'root_profile_work'/target,BASE/'restore_profile_work/candidate'/target,
              BASE/'restore_profile_work/evidence'/Path(target).name,BASE/'restore_profile_work'/Path(target).name]
  if meta.get('local_path'):candidates.insert(0,Path(meta['local_path']))
  matching=[path for path in candidates if path.is_file() and blob(path.read_bytes())==meta['git_blob']]
  assert matching,('no exact local object',target,meta['git_blob'])
  path=matching[0];raw=path.read_bytes()
  if 'bytes' in meta:assert len(raw)==meta['bytes'],target
  if 'sha256' in meta:assert sha(raw)==meta['sha256'],target
  entries.append({'path':target,'mode':'100644','type':'blob','sha':meta['git_blob']})
  verified.append({'path':target,'local':str(path),'bytes':len(raw),'sha256':sha(raw),'git_blob':blob(raw)})
  if group=='sources':sources[target]=path
assert len(entries)==50 and len({e['path'] for e in entries})==50
sys.path.insert(0,str(BASE/'restore_profile_policy_work'))
from hia.tools.toolchain import load_toolchain
load_toolchain(BASE/'load_transport_work/local-toolchain-a4')
from hepta.hia_agent_assembly import _parse_assembly_document
from hepta.hia_program import verify_program
raw=sources['hia/journal/durable_journal_policy.hepta'].read_bytes()
document=_parse_assembly_document(raw);core=verify_program(document)
assert core.sha256=='7995a274aaa75b16ea5e19f0b3f37bc49db4af32165a9a38fe76ae31702c6c4f'
assert len(document['functions'])==128
generator=load('root_profile_policy_author',sources['hia/journal/generate_durable_journal.py'])
assert '\n'.join(generator.code).encode()==raw
before=sources['hia/journal/baseline-checkpoint-policy.hepta'].read_bytes()
fragments=lambda data:{m[1].decode():m[0] for m in re.finditer(rb'(?ms)^fn ([^(]+).*?^end(?:\n|$)',data)}
old,new=fragments(before),fragments(raw)
changed=sorted(name for name,body in old.items() if new.get(name)!=body)
assert len(old)==127 and len(new)==128 and changed==['durable_journal_phase_10','durable_journal_step']
assert sorted(set(new)-set(old))==['durable_journal_restore_profile']
encoder=load('root_profile_transport_author',sources['hia/journal/generate_durable_journal_transport.py'])
text,authoring=encoder.generate(sources['hia/journal/generate_durable_journal.py'],sources['hia/journal/durable_journal_transport_program.py'])
assert text.encode()==sources['hia/journal/durable_journal_transport.hepta'].read_bytes()
assert authoring==json.loads(sources['hia/journal/durable_journal_transport.authoring.json'].read_text())
transport=verify_program(_parse_assembly_document(text.encode()))
assert transport.sha256=='4725312e5f142b3b7b045e7cb2e5b61ee3f9ba35b7b70bb64545babb96770bb2'
for target,path in sources.items():
 if target.endswith('.py'):ast.parse(path.read_bytes(),filename=target)
build=json.loads((BASE/'restore_profile_work/evidence/ordinary-build-local-v2.json').read_text())
assert build['original_core_sha256']==core.sha256 and build['original_functions_retained']==128
assert build['transport_core_sha256']==transport.sha256
image=(BASE/'restore_profile_work/evidence/heptabao-journal').read_bytes()
assert len(image)==356322 and sha(image)==build['executable_sha256']=='5e9dace6e57adf2102371fbb2d0e95b00da864fc96cd32a642d18b78b632ef8f'
assert p['results']['status']=='PASS'
assert (p['results']['candidate_core_call_total'],p['results']['native_comparison_total'],p['results']['baseline_core_call_total'])==(11319,10452,142)
for process in p['processes'].values():
 assert process['state']=='succeeded' and process['exit_code']==0 and process['output_complete'] is True
for path in (BASE/'root_profile_work/hia/tools').glob('*.py'):ast.parse(path.read_bytes(),filename=str(path))
project=json.loads((BASE/'root_profile_work/hia/project.json').read_text())
assert project['rewrite_complete'] is False and project['production_entrypoint_migrated'] is False
assert project['executables']['journal_session']['methods'].count('restore_profile')==1
report={'schema':'heptabao.restore-profile-source-integration.v1','status':'PASS',
 'parent_commit':'031010ba959c85460d03741b6b533f7bdcf11f48','checked_git_objects':verified,
 'object_count':len(entries),'source_object_count':len(sources),
 'policy_core_sha256':core.sha256,'transport_core_sha256':transport.sha256,'policy_functions':128,
 'retained_checkpoint_functions_byte_identical':125,'changed_checkpoint_functions':changed,
 'policy_and_transport_regeneration_exact':True,'native_executable_sha256':sha(image),
 'same_image_candidate_core_calls':11319,'same_image_native_comparisons':10452,'separate_baseline_core_calls':142,
 'current_paired_filesystem_pass_claimed':False,'complete_test_discovery_run':False,
 'whole_suite_execution_claimed':False,'whole_rewrite_complete':False,'production_entrypoint_migrated':False}
OUT.mkdir(parents=True,exist_ok=True)
(OUT/'source-integration.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
(BASE/'root_profile_work/component-tree-entries.json').write_text(json.dumps(entries,sort_keys=True,indent=2)+'\n')
print(json.dumps({k:report[k] for k in ('status','object_count','source_object_count','policy_functions','policy_core_sha256','transport_core_sha256','retained_checkpoint_functions_byte_identical')}))

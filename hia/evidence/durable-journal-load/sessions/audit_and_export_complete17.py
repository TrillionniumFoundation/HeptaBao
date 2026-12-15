from pathlib import Path
from hashlib import sha256
import ast,gzip,io,json,subprocess,tarfile
BASE=Path('/home/qian-qi/heptabao-load-3e83c36015e7-v1')
OUT=BASE/'session-complete17-v1'
EXPORT=BASE/'complete17-export-v1'
def sha(raw):return sha256(raw).hexdigest()
def identity(path):
 raw=Path(path).read_bytes();return {'path':str(path),'bytes':len(raw),'sha256':sha(raw)}
def unique(pairs):
 obj={}
 for key,value in pairs:
  assert key not in obj,key
  obj[key]=value
 return obj
report_path=OUT/'verification.json'
report=json.loads(report_path.read_bytes(),object_pairs_hook=unique)
assert report['schema']=='heptabao.journal.load.actual-sessions.v1' and report['status']=='PASS'
assert report['tests_run']==17 and report['paired_observation_count']==121
assert not report['original_only'] and report['native_executed'] and report['complete_method_matrix']
assert not report['failures'] and not report['errors'] and not report['skips']
fixture=BASE/'inputs/fixtures/verify_load.py';tree=ast.parse(fixture.read_bytes())
methods=sorted(node.name for cls in tree.body if isinstance(cls,ast.ClassDef) and cls.name=='LoadTests'
 for node in cls.body if isinstance(node,ast.FunctionDef) and node.name.startswith('test_'))
assert len(methods)==17
assert report['available_methods']==report['requested_methods']==report['selected_methods']==methods
assert report['runtime_timeout_seconds_per_exchange']==report['op6_single_whole_response_deadline_seconds']==5.0
assert report['per_artifact_limit']==67108864 and report['maximum_total_body_bytes']==201326592
assert report['maximum_reply_payload_bytes']==201326616 and report['maximum_reply_wire_bytes']==201326632
assert not report['fresh_candidate_original_rust_producer_claimed']
rows=report['paired_observations'];maximum=[];wire_pairs=terminal_pairs=0
for row in rows:
 assert not row['partial'] and not row['original_only']
 assert row['complete_response_equal'] and row['complete_recursive_filesystem_equal']
 assert row['every_response_matches_exact_expected_bytes']
 assert set(row['responses'])=={'original-rust','hia'}
 a,b=row['responses']['original-rust'],row['responses']['hia'];assert a==b
 if row.get('physical_closed_stdout_epipe'):
  terminal_pairs+=1;assert a['status'] is None and a['exit_code']==74 and a['stderr_hex']==''
  assert row['output_error_exits_74_and_releases_fence']
  for trace in row['trace_files'].values():assert trace['all_three_bodies_read_and_closed_before_output_failure']
  continue
 wire_pairs+=1;assert a['status']==row['expected_status']
 if a['status']==0:
  assert a['length']==24+sum(a['artifact_lengths'])
  assert a['directly_compared_body_bytes']==sum(a['artifact_lengths'])
  assert a['all_body_bytes_matched_common_expected_input']
  if a['artifact_lengths']==[67108864]*3:maximum.append(row)
 else:assert a['length']==0 and a['reply_wire_bytes']==16
assert len(rows)==121 and wire_pairs==120 and terminal_pairs==1
assert len(maximum)==1
for answer in maximum[0]['responses'].values():
 assert answer['directly_compared_body_bytes']==201326592 and answer['reply_wire_bytes']==201326632
assert maximum[0]['directly_compared_filesystem_bytes']==201326592
assert maximum[0]['complete_recursive_filesystem_equal']
fences=sum(sum(row.get('method_keeps_fence',{}).values())+
 row.get('followup',{}).get('method_fence_check_count',0) for row in rows)
assert fences==report['method_fence_check_count']==232
pins={}
for path,wanted in report['pinned_inputs'].items():
 actual=identity(path);assert actual['bytes']==wanted['bytes'] and actual['sha256']==wanted['sha256'],path
 pins[path]=actual
assert len(pins)==13 and report['binding']['source_and_executables_unchanged']
original=report['binding']['original_rust_component_identity']
assert original['original_source_unchanged'] and original['dependency_identities_unchanged']
assert original['original_source_file_count']==1254 and original['dependency_file_count']==156
assert original['original_regression_result_reused']==3 and not original['new_candidate_full_rust_producer']
rustc=Path('/home/qian-qi/heptabao-initialize-3e83c36015e7/rust198-component-v2/installed/bin/rustc')
verbose=subprocess.check_output([str(rustc),'-vV'],text=True,timeout=5)
assert verbose==original['rustc_verbose_version']==report['binding']['actual_rustc_verbose_version']
context=json.loads((BASE/'execution-context-after.json').read_bytes(),object_pairs_hook=unique)
assert context['whole_transfer_and_every_member_verified'] and context['returncode']==0
assert context['physical_capacity_reserved_and_released']>=436207616
assert context['unchanged_exchange_deadline_seconds']==5.0 and context['unchanged_artifact_limit_bytes']==67108864
assert not context['fresh_candidate_full_rust_producer_claimed']
for row in context['members'].values():assert identity(row['path'])==row,row['path']
traces=[];native_map_count=0;native_trace_count=0
for row in report['syscall_evidence']:
 actual=identity(row['path']);assert actual['bytes']==row['bytes'] and actual['sha256']==row['sha256']
 assert 'trace_parse_error' not in row
 if row['role']=='hia':
  native_trace_count+=1;closure=row['native_read_mapping_closure']
  assert closure['all_read_mappings_explicitly_released']
  assert closure['mapping_count']==closure['unmap_count']==len(closure['mappings'])==len(closure['unmaps'])
  native_map_count+=closure['mapping_count']
 traces.append(actual)
assert len(traces)==204 and native_trace_count==102
audit={'schema':'heptabao.journal.load.paired-real17-audit.v1','status':'PASS',
 'actual_job_id':'1a2771c2126-10ced-1bb57',
 'actual_request_digest':'77cebc0026296c22535c77cdf4fc5c54689f397b9d20951f590ac8387d0d670a',
 'report':identity(report_path),'fixture':identity(fixture),'methods':methods,
 'tests':17,'paired_cases':121,'complete_wire_response_pairs':120,'physical_epipe_terminal_pairs':1,
 'method_fence_checks':fences,'trace_count':len(traces),'native_trace_count':native_trace_count,
 'native_read_mappings_explicitly_unmapped':native_map_count,
 'raw_session_event_count':len(report['raw_session_events']),'trace_identities':traces,
 'pinned_inputs_rehashed':pins,'compiler_verbose_version_rechecked':verbose,
 'maximum_case':maximum[0],'maximum_reply_wire_bytes':201326632,
 'whole_maximum_response_body_bytes_compared_per_implementation':201326592,
 'whole_maximum_filesystem_bytes_compared_between_implementations':201326592,
 'execution_context':identity(BASE/'execution-context-after.json'),
 'deadline_seconds_unchanged':5.0,'artifact_limit_bytes_unchanged':67108864,
 'fresh_candidate_full_original_rust_producer_claimed':False,
 'original_source_custody_reused_from_ai395_component':True,
 'prior_original_evidence_archive_git_blob':'094f4dc9ba695b7249a3db4a2fb963c9a1b3b81d',
 'prior_original_evidence_archive_sha256':'698357eeb3ed2016cd7d98c3772c28682a89d961c6dc5619e3775e18eb956e52',
 'retained_tmpfs_infrastructure_failure':{
  'job_id':'1a2770d8c02-10ced-1ba50',
  'request_digest':'8e03ae43dec87881374b37de325299ed01c496cfe25c1972d88e00a29acba500',
  'stderr':identity(BASE/'inputs/origin-evidence/failed-tmpfs-job-logs/stderr.log'),
  'reason':'EDQUOT; no pass, no quota/access-control changes; raw failed report and traces retained.'},
 'script':identity(__file__)}
audit_path=OUT/'independent-audit.json'
with audit_path.open('x') as stream:json.dump(audit,stream,sort_keys=True,indent=2);stream.write('\n')
EXPORT.mkdir(mode=0o700)
files={}
def add(name,path):
 assert name not in files and not Path(name).is_absolute() and '..' not in Path(name).parts
 path=Path(path);assert path.is_file() and not path.is_symlink()
 raw=path.read_bytes();files[name]=(raw,{'source':str(path),'bytes':len(raw),'sha256':sha(raw)})
add('sessions/verification.json',report_path);add('sessions/independent-audit.json',audit_path)
for row in traces:add('sessions/traces/'+Path(row['path']).name,row['path'])
for name in ('execution-context-before.json','execution-context-after.json','transfer-plan.json',
             'unpack_and_run_complete17.py'):
 add('execution/'+name,BASE/name)
for path in sorted((BASE/'inputs').rglob('*')):
 if not path.is_file():continue
 relative=str(path.relative_to(BASE/'inputs'))
 if relative=='original/durable-journal-load-rust-oracle':continue
 add('inputs/'+relative,path)
add('execution/audit_and_export_complete17.py',__file__)
manifest={'schema':'heptabao.journal.load.complete17-archive.v1','status':'PASS',
 'tests':17,'paired_cases':121,'wire_response_pairs':120,'physical_epipe_pairs':1,
 'method_fence_checks':232,'trace_count':204,'native_mapping_releases':native_map_count,
 'actual_job_id':audit['actual_job_id'],'actual_request_digest':audit['actual_request_digest'],
 'fixture_git_blob':'1361734b15900c0e3e38a0a38704f4931fd324da',
 'wire_git_blob':'7b41cbbf27fb173308dabd8f6230e9068927c7c8',
 'original_component_builder_git_blob':'83101cea3aea6cd55a0131d01448fee600cb3c85',
 'original_component_receipt_git_blob':'c858df6fbf4668afb31b3f80e0207a41c2250366',
 'prior_original_evidence_archive_git_blob':audit['prior_original_evidence_archive_git_blob'],
 'original_executable_bytes_excluded':original['executable'],
 'fresh_candidate_full_original_rust_producer_claimed':False,
 'members':{name:row for name,(raw,row) in sorted(files.items())}}
manifest_raw=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
(EXPORT/'archive-manifest.json').write_bytes(manifest_raw)
archive=EXPORT/'complete17-evidence.tar.gz'
with archive.open('xb') as sink,gzip.GzipFile(filename='',mode='wb',fileobj=sink,mtime=0) as compressed,tarfile.open(fileobj=compressed,mode='w|') as tar:
 for name,(raw,row) in sorted(files.items()):
  info=tarfile.TarInfo(name);info.size=len(raw);info.mode=0o600;tar.addfile(info,io.BytesIO(raw))
 info=tarfile.TarInfo('archive-manifest.json');info.size=len(manifest_raw);info.mode=0o600;tar.addfile(info,io.BytesIO(manifest_raw))
with tarfile.open(archive,'r:gz') as tar:
 members=tar.getmembers();assert len(members)==len(files)+1
 for member in members:
  raw=tar.extractfile(member).read()
  assert raw==(manifest_raw if member.name=='archive-manifest.json' else files[member.name][0]),member.name
raw=report_path.read_bytes();compressed=gzip.compress(raw,mtime=0)
(EXPORT/'verification.json.gz').write_bytes(compressed);assert gzip.decompress(compressed)==raw
result={'schema':'heptabao.journal.load.complete17-export.v1','status':'AUDITED_AND_EXPORTED',
 'audit':identity(audit_path),'report':identity(report_path),'archive':identity(archive),
 'manifest':identity(EXPORT/'archive-manifest.json'),'report_gzip':identity(EXPORT/'verification.json.gz'),
 'member_count':len(files)+1,'all_archive_member_bytes_readback_equal':True,
 'native_read_mappings_explicitly_unmapped':native_map_count,'trace_count':len(traces),
 'event_count':len(report['raw_session_events']),'pinned_input_count':len(pins),'script':identity(__file__)}
with (EXPORT/'export-receipt.json').open('x') as stream:json.dump(result,stream,sort_keys=True,indent=2);stream.write('\n')
print(json.dumps(result),flush=True)

"""Verify complete failed archives without rerunning or changing their tests."""
from pathlib import Path
import hashlib, json, tarfile

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = [
 ('v2',243,'6e153a22f4f90ca9b949c177fd8d462e240aae6ce2bba7047b9413dc8cb99d1c','70dda580f8e42c390730d1f48936c76c3bd1d41b7bf6e7ba89f0ba568b5cc471'),
 ('v3',244,'f0c8677dd62e89d7397684ebcd4e0b1f4b825ab900f6b7a5268a3307a7a70491','c2d9fe7aa8aca4c5e0247f4364f073a35ec95c1c3e78e387229e166f78d986e3')]
results=[]
for version,count,archive_sha,report_sha in EXPECTED:
 name='public-finish-paired-'+version+'-failed.tar.xz'
 path=ROOT/'finish_restore_policy_work/generation2'/name; raw=path.read_bytes()
 assert hashlib.sha256(raw).hexdigest()==archive_sha
 with tarfile.open(path,'r:xz') as archive:
  members=archive.getmembers(); names=[m.name for m in members]
  assert len(members)==count and len(set(names))==count and all(m.isfile() for m in members)
  assert all(not Path(n).is_absolute() and '..' not in Path(n).parts for n in names)
  manifest=json.load(archive.extractfile('MANIFEST.json'))
  assert set(manifest['files'])==set(names)-{'MANIFEST.json'}
  for n,expected in manifest['files'].items():
   b=archive.extractfile(n).read()
   assert len(b)==expected['bytes'] and hashlib.sha256(b).hexdigest()==expected['sha256']
  report_raw=archive.extractfile(next(n for n in names if n.endswith('/verification.json'))).read()
  assert hashlib.sha256(report_raw).hexdigest()==report_sha
  r=json.loads(report_raw); receipt=json.load(archive.extractfile('execution-receipt.json'))
  assert manifest['status']==r['status']==receipt['status']=='FAIL'
  assert r['tests_run']==receipt['tests_run']==18 and receipt['returncode']==1
  assert len(r['failures'])==receipt['failure_count']==1 and not r['errors'] and not r['skips']
  assert 'test_16_wire_bounds_magic_unknown_and_all_truncated_fields' in r['failures'][0][0]
  assert r['runtime_timeout_seconds_per_exchange']==receipt['single_exchange_deadline_seconds']==5
  assert r['module_deadline_seconds']==receipt['module_deadline_seconds']==180
  rows=r['paired_observations']
  complete=sum(x.get('complete_response_equal') is True and x.get('complete_recursive_filesystem_equal') is True for x in rows)
  terminal=sum(x.get('complete_terminal_output_prefix_equal') is True for x in rows)
  assert complete==r['complete_wire_response_pair_count'] and terminal==r['complete_terminal_pair_count']
  assert complete+terminal==r['paired_observation_count']
  mismatch=[{k:x.get(k) for k in ('label','partial','expected_status','expected_exit','observed_exits')} for x in rows if x.get('observed_exits')=={'original-rust':0,'hia':64}]
  if version=='v3': assert len(mismatch)==1 and mismatch[0]['expected_exit']==0 and mismatch[0]['expected_status']==10
  results.append(dict(archive=name,bytes=len(raw),sha256=archive_sha,git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),all_archive_members_verified=count,report_sha256=report_sha,preserved_status='FAIL',tests_run=18,failures=r['failures'],errors=[],skips=[],observations_including_partial=len(rows),complete_reply_and_filesystem_pairs=complete,strict_terminal_prefix_pairs=terminal,partial_rows=sum(x.get('partial') is True for x in rows),actual_exit_mismatch=mismatch,source_fixture_sha256=receipt['source_identities']['hia/journal/verify_finish_restore.py']['sha256']))
result={'schema':'heptabao.finish-failed-sessions-custody.v1','status':'COMPLETE_ARCHIVES_VERIFIED_TEST_FAILURES_PRESERVED','archives':results,'runtime_tests_rerun_by_this_review':False,'whole_product_completion_claimed':False,'initial_read_only_inspection_error':'len() attempted on a boolean field; no archive modified'}
(ROOT/'finish_restore_root_work/hia/evidence/finish-restore/root-failed-session-custody.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
print(json.dumps({'status':result['status'],'archives':[{k:v for k,v in x.items() if k!='failures'} for x in results]},sort_keys=True))

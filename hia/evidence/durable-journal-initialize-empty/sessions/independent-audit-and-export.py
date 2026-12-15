import pathlib,json,hashlib,tarfile,gzip,io,stat,subprocess
base=pathlib.Path("/home/qq/heptabao-hia-3e83c36015e7-20261214")
src=base/'initialize-sessions-complete17-v1'
p=src/'verification.json'
raw=p.read_bytes()
assert hashlib.sha256(raw).hexdigest()=='097d73d725e2e862069f5fd15d4410adf499b95568cbd54d44eb2a45129b7dab'
d=json.loads(raw)
assert d['status']=='PASS' and d['tests_run']==17 and d['complete_method_matrix'] is True
assert d['selected_methods']==d['available_methods']==d['requested_methods']
assert not d['failures'] and not d['errors'] and not d['skips']
assert d['runtime_timeout_seconds_per_exchange']==5.0 and d['per_artifact_limit']==67108864 and d['maximum_total_body_bytes']==201326592
assert d['paired_observation_count']==len(d['paired_observations'])==154 and d['method_fence_check_count']==274
assert d['binding']['admission_complete'] is True and d['binding']['source_and_executables_unchanged'] is True
for r in d['paired_observations']:
 assert r['complete_response_equal'] is True and r['complete_recursive_filesystem_equal'] is True
maxrows=[r for r in d['paired_observations'] if r['method']=='test_07_three_exact_64mib_bodies']
assert len(maxrows)==1
mx=maxrows[0]
assert [b['bytes'] for b in mx['bodies']]==[67108864]*3
assert mx['full_file_bytes_compared']==201326592 and mx['expected_status']==0
assert mx['responses']=={'hia':{'body_hex':'','length':0,'status':0},'original-rust':{'body_hex':'','length':0,'status':0}}
assert all(mx['method_keeps_fence'].values()) and mx['explicit_close_releases_fence'] is True
def read_regular(q):
 before=q.lstat();assert stat.S_ISREG(before.st_mode)
 b=q.read_bytes();after=q.lstat()
 assert (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
 return b
pins={}
for name,identity in d['pinned_inputs'].items():
 b=read_regular(pathlib.Path(name))
 assert len(b)==identity['bytes'] and hashlib.sha256(b).hexdigest()==identity['sha256'],name
 pins[name]=b
rustc=next(name for name in pins if name.endswith('/bin/rustc'))
actual_vv=subprocess.check_output([rustc,'-vV'],text=True,timeout=5)
assert actual_vv==d['binding']['actual_rustc_verbose_version']
payload={'verification.json':raw}
trace_inventory=[]
for row in d['syscall_evidence']:
 q=pathlib.Path(row['path'])
 assert q.parent==src and q.name.endswith('.strace')
 b=read_regular(q)
 assert len(b)==row['bytes'] and hashlib.sha256(b).hexdigest()==row['sha256']
 name='strace/'+q.name
 assert name not in payload
 payload[name]=b
 trace_inventory.append({'archive_name':name,'bytes':len(b),'sha256':row['sha256'],'role':row['role'],'label':row['label'],'injections_observed':row['injections_observed']})
assert len(trace_inventory)==208
for name,b in pins.items():
 q=pathlib.Path(name)
 if q.name in ('verify_initialize_empty.py','verify_journal.py','journal_initialize_wire_oracle.rs','component-receipt.json','build.json','heptabao-journal'):
  dest='inputs/'+q.name
 elif '/HeptaBao/crates/' in name:
  dest='inputs/original-source/'+name.split('/HeptaBao/',1)[1]
 else: continue
 assert dest not in payload
 payload[dest]=b
execution=json.loads("{\"request\":{\"host\":\"ai395\",\"executable\":\"/usr/bin/python3\",\"args\":[\"-B\",\"/home/qq/heptabao-hia-3e83c36015e7-20261214/initialize-session-fixture-dev-v1/verify_initialize_empty.py\",\"--native\",\"/home/qq/heptabao-hia-3e83c36015e7-20261214/toolchain-initializer-transport-v3/native-build-v2/heptabao-journal\",\"--rust\",\"/home/qq/heptabao-hia-3e83c36015e7-20261214/initialize-wire-component-retry-v1/result/durable-journal-initialize-rust-oracle\",\"--native-build\",\"/home/qq/heptabao-hia-3e83c36015e7-20261214/toolchain-initializer-transport-v3/native-build-v2/build.json\",\"--rust-identity\",\"/home/qq/heptabao-hia-3e83c36015e7-20261214/initialize-wire-component-retry-v1/result/component-receipt.json\",\"--rust-wire\",\"/home/qq/heptabao-hia-3e83c36015e7-20261214/initialize-wire-component-retry-v1/result/journal_initialize_wire_oracle.rs\",\"--rustc\",\"/home/qq/.rustup/toolchains/1.98.0-x86_64-unknown-linux-gnu/bin/rustc\",\"--repository\",\"/home/qq/heptabao-hia-3e83c36015e7-20261214/journal-qualified-e947/HeptaBao\",\"--fixtures\",\"/home/qq/heptabao-hia-3e83c36015e7-20261214/journal-create-new-sessions-v2/verify_journal.py\",\"--output\",\"/home/qq/heptabao-hia-3e83c36015e7-20261214/initialize-sessions-complete17-v1\",\"--native-build-sha256\",\"160671d519c20bd942aeee0c015642bd09721e8d0be1b6c5fee25552af7d1479\",\"--rust-identity-sha256\",\"204cc6fb7de9314221d1d38fe4531bc274b8231ac6fcc5a9899c5482801a6485\",\"--strace\",\"/usr/bin/strace\"],\"cwd\":\"/home/qq/heptabao-hia-3e83c36015e7-20261214\",\"idempotency_key\":\"bao-3e83-initialize-real-complete17-v1\",\"timeout_seconds\":180,\"nice\":5},\"status\":{\"at_unix_ms\":1797290108756,\"audit_recorded\":true,\"automatic_retry\":false,\"cancelled\":false,\"exit_code\":0,\"job_id\":\"1a276d697a7-10ced-1b65b\",\"launch_nonce\":\"ba5467c3705b9e8b26c00f3223209c8d\",\"log_bytes\":{\"stderr\":{\"seen\":2507,\"stored\":2507},\"stdout\":{\"seen\":141,\"stored\":141}},\"log_errors\":{\"stderr\":null,\"stdout\":null},\"log_synced\":{\"stderr\":true,\"stdout\":true},\"log_truncated\":{\"stderr\":false,\"stdout\":false},\"output_complete\":true,\"output_durable\":true,\"state\":\"succeeded\",\"terminal_publication_confirmed\":true,\"terminal_publication_protocol\":1,\"timed_out\":false},\"stdout\":\"{\\\"status\\\": \\\"PASS\\\", \\\"tests_run\\\": 17, \\\"paired_observation_count\\\": 154, \\\"method_fence_check_count\\\": 274, \\\"elapsed_seconds\\\": 3.0579428980126977}\\n\",\"stderr\":\"test_01_opaque_empty_and_small_binary_bodies (__main__.InitializeTests.test_01_opaque_empty_and_small_binary_bodies) ... ok\\ntest_02_open_owner_allows_unrelated_entries (__main__.InitializeTests.test_02_open_owner_allows_unrelated_entries) ... ok\\ntest_03_each_existing_active_name_and_type_rejects (__main__.InitializeTests.test_03_each_existing_active_name_and_type_rejects) ... ok\\ntest_04_stale_regular_symlink_hardlink_and_fifo_temps (__main__.InitializeTests.test_04_stale_regular_symlink_hardlink_and_fifo_temps) ... ok\\ntest_05_temp_directory_errors_clean_only_prepared_prefix (__main__.InitializeTests.test_05_temp_directory_errors_clean_only_prepared_prefix) ... ok\\ntest_06_second_initialize_and_live_journal_operations (__main__.InitializeTests.test_06_second_initialize_and_live_journal_operations) ... ok\\ntest_07_three_exact_64mib_bodies (__main__.InitializeTests.test_07_three_exact_64mib_bodies) ... ok\\ntest_08_actual_prepare_publish_and_sync_order (__main__.InitializeTests.test_08_actual_prepare_publish_and_sync_order) ... ok\\ntest_09_open_metadata_and_guard_failures_keep_exact_temporaries (__main__.InitializeTests.test_09_open_metadata_and_guard_failures_keep_exact_temporaries) ... ok\\ntest_10_write_errors_eintr_retry_and_real_file_size_limit (__main__.InitializeTests.test_10_write_errors_eintr_retry_and_real_file_size_limit) ... ok\\ntest_11_temporary_fsync_errors_and_eintr_retry (__main__.InitializeTests.test_11_temporary_fsync_errors_and_eintr_retry) ... ok\\ntest_12_preparation_unlink_errors_are_not_retried (__main__.InitializeTests.test_12_preparation_unlink_errors_are_not_retried) ... ok\\ntest_13_rename_and_pre_rename_errors_preserve_published_prefix (__main__.InitializeTests.test_13_rename_and_pre_rename_errors_preserve_published_prefix) ... ok\\ntest_14_directory_sync_errors_keep_remaining_prepared_files (__main__.InitializeTests.test_14_directory_sync_errors_keep_remaining_prepared_files) ... ok\\ntest_15_cleanup_unlink_errors_do_not_replace_original_failure (__main__.InitializeTests.test_15_cleanup_unlink_errors_do_not_replace_original_failure) ... ok\\ntest_16_wire_length_admission_and_truncated_bodies_do_not_call_method (__main__.InitializeTests.test_16_wire_length_admission_and_truncated_bodies_do_not_call_method) ... ok\\ntest_17_owned_directory_anchor_survives_path_replacement (__main__.InitializeTests.test_17_owned_directory_anchor_survives_path_replacement) ... ok\\n\\n----------------------------------------------------------------------\\nRan 17 tests in 3.006s\\n\\nOK\\n\"}")
audit={'schema':'heptabao.initialize-empty.complete17.independent-evidence.v1','status':'PASS','report':{'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()},'report_all_17_methods_complete':True,'maximum_body_bytes_each':67108864,'maximum_body_bytes_compared':201326592,'maximum_physical_bytes_created_by_both_implementations':402653184,'maximum_row':mx,'paired_observations':154,'fence_checks':274,'trace_count':208,'raw_events':len(d['raw_session_events']),'all_12_pinned_inputs_rehashed_after_test':len(pins)==12,'pinned_inputs':d['pinned_inputs'],'rustc_verbose_version':actual_vv,'trace_inventory':trace_inventory,'execution':execution,'strict_limits_changed':False,'fresh_exact_candidate_original_producer_claimed':False,'whole_backend_replaced':False,'production_server_activated':False,'scope':'Actual original-Rust/HIA component differential including full three 64MiB physical bodies; original Rust component reuses prior complete producer; not fresh candidate CI qualification.'}
assert audit['all_12_pinned_inputs_rehashed_after_test']
auditraw=(json.dumps(audit,sort_keys=True,indent=2)+'\n').encode()
payload['independent-audit.json']=auditraw
manifest={'schema':'heptabao.initialize-empty.complete17.archive.v1','entries':[{'name':name,'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()} for name,b in sorted(payload.items())]}
manifestraw=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()
payload['manifest.json']=manifestraw
out=base/'initialize-sessions-complete17-export-v1'
out.mkdir(mode=0o700)
(out/'independent-audit.json').write_bytes(auditraw)
(out/'manifest.json').write_bytes(manifestraw)
gz=gzip.compress(raw,compresslevel=9,mtime=0)
(out/'verification.json.gz').write_bytes(gz)
arc=out/'complete17-evidence.tar.gz'
with arc.open('xb') as stream:
 with gzip.GzipFile(filename='',mode='wb',fileobj=stream,mtime=0) as compressor:
  with tarfile.open(fileobj=compressor,mode='w|',format=tarfile.USTAR_FORMAT) as tar:
   for name,b in sorted(payload.items()):
    info=tarfile.TarInfo(name);info.size=len(b);info.mode=0o500 if name.endswith('/heptabao-journal') else 0o400;info.mtime=0;info.uid=0;info.gid=0;info.uname='';info.gname=''
    tar.addfile(info,io.BytesIO(b))
receipt={'schema':'heptabao.initialize-empty.complete17.export-receipt.v1','status':'PASS','independent_audit_pass':True,'files':[{'path':str(q),'bytes':q.stat().st_size,'sha256':hashlib.sha256(q.read_bytes()).hexdigest()} for q in (out/'independent-audit.json',out/'manifest.json',out/'verification.json.gz',arc)],'archive_entries':len(payload),'trace_count':208,'max_bytes_compared':201326592,'actual_test_job_id':execution['status']['job_id']}
(out/'export-receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
print(json.dumps(receipt,sort_keys=True,indent=2),flush=True)

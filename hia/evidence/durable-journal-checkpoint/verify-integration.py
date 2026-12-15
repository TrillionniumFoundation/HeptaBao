"""Check the integrated source/discovery without claiming an executed full suite."""
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT=Path('/dev/shm/heptabao-3e83c36015e7-product')
WORK=Path('/workspace/scratch/3e83c36015e7/root_product_work/checkpoint-integration')
WORK.mkdir(exist_ok=True)
sys.path.insert(0,str(ROOT))
os.chdir(ROOT)
from hia.tools.qualify import test_ids
from hia.tools.inventory import inventory
from hia.tools.toolchain import load_toolchain

load_toolchain()
from hepta.hia_agent_assembly import _parse_assembly_document
from hepta.hia_program import verify_program

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module

policy_path=ROOT/'hia/journal/durable_journal_policy.hepta'
policy_raw=policy_path.read_bytes()
generator=load('checkpoint_integration_generator',ROOT/'hia/journal/generate_durable_journal.py')
assert '\n'.join(generator.code).encode()==policy_raw
program=verify_program(_parse_assembly_document(policy_raw))
assert program.sha256=='4c8c27d3968b98813c4658fc679a22da8f7285359a5a2ab66b7fa4d9ca5fbdc2'
transport=load('checkpoint_integration_encoder',ROOT/'hia/journal/generate_durable_journal_transport.py')
source,authoring=transport.generate(ROOT/'hia/journal/generate_durable_journal.py',ROOT/'hia/journal/durable_journal_transport_program.py')
assert source.encode()==(ROOT/'hia/journal/durable_journal_transport.hepta').read_bytes()
assert authoring==json.loads((ROOT/'hia/journal/durable_journal_transport.authoring.json').read_text())

loader=unittest.TestLoader()
selected=test_ids(loader.discover(str(ROOT/'hia/tests'),pattern='test_*.py'))
assert not loader.errors,loader.errors
assert len(selected)==len(set(selected))
baseline_path=Path('/workspace/scratch/3e83c36015e7/root_artifacts/ci178-qualification.json')
baseline=json.loads(baseline_path.read_text())
assert baseline['source_commit']=='8fb56da3183fb3fd7cfd82a7811fc17195135a87'
assert baseline['tests_run']==1040 and baseline['result']=='PASS'
previous=baseline['selected_test_ids']
assert not (Counter(previous)-Counter(selected))
added=sorted((Counter(selected)-Counter(previous)).elements())
assert len(selected)==1070 and len(added)==30
assert sum('test_journal_checkpoint.' in test for test in added)==26
assert sum('test_qualification_isolation.' in test for test in added)==4

syntax=[]
for path in sorted((ROOT/'hia').rglob('*.py')):
    compile(path.read_bytes(),str(path),'exec');syntax.append(str(path.relative_to(ROOT)))
assert not list((ROOT/'hia').rglob('*.pyc'))
assert not list((ROOT/'hia').rglob('*.pyo'))
info=inventory()
assert (info['native_hia_source_files'],info['native_hia_function_definitions'])==(53,985)

commands=[]
for name,command in [
    ('workflow-trust',[sys.executable,'-B','scripts/validate_workflow_trust.py']),
    ('whitespace',['git','diff','--check']),
]:
    result=subprocess.run(command,cwd=ROOT,env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1'),
                          capture_output=True,timeout=60)
    (WORK/(name+'.stdout.log')).write_bytes(result.stdout)
    (WORK/(name+'.stderr.log')).write_bytes(result.stderr)
    commands.append({'name':name,'argv':command,'returncode':result.returncode,
                     'stdout_sha256':sha256(result.stdout).hexdigest(),
                     'stderr_sha256':sha256(result.stderr).hexdigest()})
    assert result.returncode==0,(name,result.stderr.decode(errors='replace'))
    if name=='workflow-trust':
        check=json.loads(result.stdout);assert check['result']=='PASS' and not check['failures']

report={'schema':'heptabao.checkpoint-integration-discovery.v1',
    'status':'SOURCE_GENERATION_DISCOVERY_AND_STATIC_GATES_PASS',
    'observed_utc':datetime.now(timezone.utc).isoformat(),
    'intended_parent':'485d27f0f24d4f41be6d93a495cdf18164f188e9',
    'local_checkout_base':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),
    'local_checkout_is_uncommitted_integration':True,
    'policy_core_sha256':program.sha256,'policy_regeneration_exact':True,
    'transport_regeneration_and_authoring_exact':True,
    'discovery':{'selected_test_ids':selected,'tests':len(selected),
        'modules':len(set(test.rsplit('.',2)[0] for test in selected)),
        'baseline_commit':baseline['source_commit'],
        'baseline_report_sha256':sha256(baseline_path.read_bytes()).hexdigest(),
        'all_1040_baseline_test_ids_retained':True,'added_tests':added,
        'test_methods_executed_by_discovery':0},
    'syntax_files':syntax,'syntax_file_count':len(syntax),'project_bytecode_present':False,
    'commands':commands,'inventory':{key:info[key] for key in (
        'workspace_crates','primary_server_dependency_crates','legacy_rust_files',
        'legacy_rust_lines_including_tests','whole_crates_replaced','registered_native_kernels',
        'native_hia_source_files','native_hia_source_lines','native_hia_function_definitions')},
    'complete_fresh_ci_pass':False,'whole_rewrite_complete':False,
    'production_entrypoint_migrated':False}
(WORK/'integration.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
(WORK/'inventory.json').write_text(json.dumps(info,sort_keys=True,indent=2)+'\n')
print(json.dumps({'status':report['status'],'tests':len(selected),'modules':report['discovery']['modules'],
                  'syntax_files':len(syntax),'native_functions':985,'workflow_count':len(check['checked'])}))

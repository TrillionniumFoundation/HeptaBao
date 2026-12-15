"""Compile the complete new policy with the unchanged admitted native compiler."""
from pathlib import Path
import hashlib,json,sys,time,types,traceback
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parent;BASE=ROOT.parent
J=ROOT/'generation3/hia/journal';PIN=BASE/'load_transport_work/local-toolchain-a4'
BUILD=Path('/dev/shm/heptabao-3e83c36015e7-staged-policy-v4')
COMPILER=BASE/'load_transport_work/native-inputs-v1/B3.image.bin'
COLD=BASE/'load_transport_work/native-inputs-v1/cold.json'
sys.path.insert(0,str(BASE/'restore_profile_work/candidate'))
from hia.tools.toolchain import load_toolchain,verify_toolchain
load_toolchain(PIN)
from tools.build_hia_json_preflight import admit_cold_build,current_sources
from tools.qualify_hia_selfhost import compile_stage
from hepta.hia_agent_assembly import _parse_assembly_document,render_assembly
from hepta.hia_program import verify_program
sha=lambda b:hashlib.sha256(b).hexdigest()
pins={p:p.read_bytes() for p in [COMPILER,COLD,J/'generate_durable_restore.py',J/'durable_restore_policy.hepta',J/'generate_durable_journal.py']}
admitted=admit_cold_build(pins[COMPILER],pins[COLD]);assert len(admitted)==1151 and current_sources()==admitted
m=types.ModuleType('exact_restore_authoring');m.__file__=str(J/'generate_durable_restore.py')
exec(compile(pins[J/'generate_durable_restore.py'],m.__file__,'exec'),m.__dict__)
assert '\n'.join(m.code).encode()==pins[J/'durable_restore_policy.hepta']
doc=_parse_assembly_document(pins[J/'durable_restore_policy.hepta']);core=verify_program(doc)
ordered=sorted(doc['functions'],key=lambda f:f['name']!='durable_restore_step')
canonical=render_assembly(verify_program({**doc,'functions':ordered})).encode()
BUILD.mkdir(mode=0o700);(BUILD/'policy-input.hepta').write_bytes(canonical)
report={'schema':'heptabao.staged-restore-policy-native-component.v1','status':'RUNNING','functions':len(ordered),
 'instructions':sum(' = ' in x and x.startswith('  ') for x in pins[J/'durable_restore_policy.hepta'].decode().splitlines()),
 'complete_core_sha256':core.sha256,'source_sha256':sha(pins[J/'durable_restore_policy.hepta']),
 'complete_method_qualification_claimed':False,'limits_changed':False}
started=time.monotonic()
try:
 image,receipt=compile_stage(BUILD,'policy',COMPILER,canonical)
 report['native_compile']=receipt
 report['image']={'path':str(image),'bytes':image.stat().st_size,'sha256':sha(image.read_bytes())}
 assert all(p.read_bytes()==raw for p,raw in pins.items());assert current_sources()==admitted
 report['toolchain']=verify_toolchain(PIN);report['status']='NATIVE_POLICY_COMPONENT_PASS'
except BaseException:report['status']='FAIL';report['exception']=traceback.format_exc();raise
finally:
 report['elapsed_seconds']=time.monotonic()-started
 report['inputs']={str(p):{'bytes':len(b),'sha256':sha(b)} for p,b in pins.items()}
 (ROOT/'staged-policy-native-v4.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
 (BUILD/'component.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
 print(json.dumps({k:v for k,v in report.items() if k not in ('native_compile','inputs')}))


PERSISTENT=ROOT/'native-component-generation3-v2'
PERSISTENT.mkdir(mode=0o700)
for name in ('policy-input.hepta','policy.image.bin','component.json'):(PERSISTENT/name).write_bytes((BUILD/name).read_bytes())

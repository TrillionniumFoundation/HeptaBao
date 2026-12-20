"""Compile the native restore action encoder under unchanged cold admission."""
from pathlib import Path
from hashlib import sha256
import importlib.util
import json
import sys
import time

sys.dont_write_bytecode = True
TASK = Path(__file__).resolve().parent
BASE = TASK.parent
REPO = TASK / 'candidate'
JOURNAL = TASK / 'generation2/hia/journal'
POLICY_GENERATOR = REPO / 'hia/journal/generate_durable_journal.py'
BUILD = Path('/dev/shm/heptabao-3e83c36015e7-restore-method-encoder-v2')
COMPILER = BASE / 'load_transport_work/native-inputs-v1/B3.image.bin'
COLD = BASE / 'load_transport_work/native-inputs-v1/cold.json'
PIN = BASE / 'load_transport_work/local-toolchain-a4'
sys.path.insert(0, str(REPO))
from hia.tools.toolchain import load_toolchain, verify_toolchain

load_toolchain(PIN)
from tools.build_hia_json_preflight import admit_cold_build, current_sources
from tools.qualify_hia_selfhost import compile_stage
from hepta.hia_agent_assembly import _parse_assembly_document, render_assembly
from hepta.hia_program import verify_program


def source(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


paths = [COMPILER, COLD, POLICY_GENERATOR,
         JOURNAL / 'generate_durable_restore_transport.py',
         JOURNAL / 'durable_restore_transport_program.py',
         JOURNAL / 'durable_restore_transport.hepta',
         JOURNAL / 'durable_restore_transport.authoring.json', Path(__file__).resolve()]
pins = {p: p.read_bytes() for p in paths}
admitted = admit_cold_build(pins[COMPILER], pins[COLD])


def custody():
    if any(p.read_bytes() != raw for p, raw in pins.items()):
        raise ValueError('Pinned component source or compiler changed')
    if current_sources() != admitted:
        raise ValueError('Full admitted compiler source closure changed')
    verify_toolchain(PIN)


author = source('restore_method_encoder_v2', JOURNAL / 'generate_durable_restore_transport.py')
text, metadata = author.generate(POLICY_GENERATOR,
                                 JOURNAL / 'durable_restore_transport_program.py')
assert text.encode() == pins[JOURNAL / 'durable_restore_transport.hepta']
assert metadata == json.loads(pins[JOURNAL / 'durable_restore_transport.authoring.json'])
document = _parse_assembly_document(text.encode())
assert document['functions'][0]['name'] == 'durable_restore_transport_pack'
core = verify_program(document)
canonical = render_assembly(core).encode()
custody()
BUILD.mkdir(mode=0o700)
(BUILD / 'transport-input.hepta').write_bytes(canonical)
started = time.monotonic()
image, receipt = compile_stage(BUILD, 'transport', COMPILER, canonical)
elapsed = time.monotonic() - started
custody()
report = {
    'schema': 'heptabao.restore-method-encoder-native.v2',
    'status': 'NATIVE_METHOD_ENCODER_COMPONENT_PASS',
    'compiler_reused': True, 'fresh_cold_qualification_claimed': False,
    'compiler_sha256': sha256(pins[COMPILER]).hexdigest(),
    'cold_report_sha256': sha256(pins[COLD]).hexdigest(),
    'complete_cold_sources': admitted, 'toolchain': verify_toolchain(PIN),
    'core_sha256': core.sha256, 'functions': len(document['functions']),
    'instructions': sum(line.startswith('  ') and ' = ' in line for line in text.splitlines()),
    'application_inputs': {str(p): {'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}
                           for p, raw in pins.items()},
    'native_compile': receipt, 'elapsed_seconds': elapsed,
    'image': {'path': str(image), 'bytes': image.stat().st_size,
              'sha256': sha256(image.read_bytes()).hexdigest()},
    'claims': {'two_image_packer_compiled': True, 'method_actions_complete': True,
               'complete_restore_product_claimed': False, 'compiler_limits_changed': False},
}
(BUILD / 'result.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
small = {k: v for k, v in report.items() if k not in ('complete_cold_sources', 'application_inputs')}
(TASK / 'encoder-native-methods-v2.json').write_text(json.dumps(small, sort_keys=True, indent=2) + '\n')
print(json.dumps(small, sort_keys=True))

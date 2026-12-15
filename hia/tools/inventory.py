"""Inventory the full rewrite denominator without equating kernels to crates."""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tomllib
from .toolchain import REPOSITORY_ROOT


def inventory(root=REPOSITORY_ROOT):
    root=Path(root).resolve()
    project=json.loads((root/'hia/project.json').read_text())
    manifest=tomllib.loads((root/'Cargo.toml').read_text())
    members=[]
    for pattern in manifest['workspace']['members']:
        members.extend(p for p in root.glob(pattern) if (p/'Cargo.toml').is_file())
    if len(set(members))!=len(members):raise ValueError('Duplicate workspace members')
    manifests={p.resolve():tomllib.loads((p/'Cargo.toml').read_text()) for p in members}
    packages={path:data['package']['name'] for path,data in manifests.items()}
    graph={name:set() for name in packages.values()}
    for path,data in manifests.items():
        tables=[data.get('dependencies',{})]
        tables.extend(target.get('dependencies',{}) for target in data.get('target',{}).values())
        for table in tables:
            for dependency,spec in table.items():
                if not isinstance(spec,dict):continue
                base=path
                if spec.get('workspace'):
                    spec=manifest['workspace'].get('dependencies',{}).get(dependency,{})
                    base=root
                if not isinstance(spec,dict) or 'path' not in spec:continue
                target=(base/spec['path']).resolve()
                if target in packages:graph[packages[path]].add(packages[target])
    runtime=set();pending=['heptabao-server']
    while pending:
        name=pending.pop()
        if name not in runtime:
            runtime.add(name);pending.extend(graph[name]-runtime)
    kernels={}
    profiles=[]
    hia_sources=set()
    for name,item in project['modules'].items():
        for source in item['sources']:
            p=root/source
            if not p.is_relative_to(root) or not p.is_file() or p.suffix!='.hepta':
                raise ValueError(f'Invalid HIA source: {source}')
            hia_sources.add(source)
        if not item['remaining']:raise ValueError('Kernel status cannot silently become complete')
        kernels.setdefault(item['legacy_crate'],[]).append(name)
        profiles.append({'module':name,'legacy_crate':item['legacy_crate'],
                         'status':item['status'],'public_exports':item['exports'],
                         'remaining':item['remaining']})
    for executable in project.get('executables',{}).values():
        for source in executable['sources']:
            p=(root/source).resolve()
            if not p.is_relative_to(root) or not p.is_file() or p.suffix!='.hepta':
                raise ValueError(f'Invalid executable HIA source: {source}')
            hia_sources.add(source)
    crates=[]
    for member in sorted(members):
        cargo=tomllib.loads((member/'Cargo.toml').read_text())
        name=cargo['package']['name']
        sources=sorted(member.rglob('*.rs'))
        digest=hashlib.sha256()
        for path in sources:
            digest.update(path.relative_to(root).as_posix().encode()+b'\0'+path.read_bytes()+b'\0')
        crates.append({'crate':name,'path':str(member.relative_to(root)),
            'rust_files':len(sources),'rust_lines':sum(len(p.read_bytes().splitlines()) for p in sources),
            'source_sha256':digest.hexdigest(),'native_kernels':sorted(kernels.get(name,[])),
            'in_primary_server_dependency_closure':name in runtime,
            'crate_replaced':False,'production_integration_verified':False})
    if set(kernels)-{row['crate'] for row in crates}:raise ValueError('HIA module names an unknown original crate')
    extensions=Counter()
    paths=subprocess.check_output(['git','ls-files','-z'],cwd=root).decode().split('\0')
    for path in filter(None,paths):
        if path.startswith(('clients/','bootstrap/','tools/')):
            suffix=Path(path).suffix
            if suffix in {'.py','.go','.java','.js','.mjs','.sql','.rs','.c','.h'}:extensions[suffix]+=1
    gates=[
        {'id':'complete-original-behavior','state':'open','reason':'Every original crate still has retained Rust source and no whole-crate replacement evidence.'},
        {'id':'primary-service-entrypoint','state':'open','reason':'The HTTP/TLS/storage/authentication product entrypoint remains Rust.'},
        {'id':'secret-lifecycle-and-crypto','state':'open','reason':'Explicit owned SecretValue regions are implemented, but nominal custom Drop, caller custody, crypto providers and persistent key custody remain open.'},
        {'id':'durability-and-ha','state':'open','reason':'Standalone FileBackend components implement open/create_new, initialize_empty, load, append/truncate, checkpoint, descriptor restore_profile and staged replacement/commitment reads; staged maximum-size and paired sessions have recorded source-bound passes. The finish_restore HIA/native component exists but still needs actual public-method qualification. Public owner interfaces, publish_restore, fifteen immutable-object methods, encrypted service recovery, CURRENT/CAS, Raft/providers and production integration remain open; every combined candidate retains its own qualification requirement.'},
        {'id':'clients-and-platform-bridges','state':'open','reason':'Android, Chromium, SDK/KMS bridges, clients and SQL lifecycle remain separate migration surfaces.'},
        {'id':'native-platform-matrix','state':'open','reason':'Current kernel backend is Linux x86-64; other supported product targets are not qualified.'},
        {'id':'remote-ci','state':'requires-current-run-evidence','reason':'Verified complete GitHub HIA run 49387403565 belongs to exact 79b533f (991 tests); this is HIA and associated oracle evidence, not whole-product Rust qualification. Earlier candidates and cold timeouts remain recorded. Every later candidate requires its own source-bound full run.'},
        {'id':'native-service-transport','state':'open','reason':'A persistent native journal owner now performs bounded physical file operations; network/TLS, provider transports and complete durable service dispatch remain open.'},
        {'id':'compatibility-and-retirement','state':'open','reason':'Full compatibility acceptance and old-runtime retirement have not been executed.'},
    ]
    return {'schema':'heptabao.hia-migration-inventory.v1','rewrite_complete':False,
            'production_entrypoint_migrated':False,'workspace_crates':len(crates),
            'primary_server_dependency_crates':len(runtime),
            'native_profiles_in_primary_server_crates':[p['module'] for p in profiles if p['legacy_crate'] in runtime],
            'legacy_rust_files':sum(c['rust_files'] for c in crates),
            'legacy_rust_lines_including_tests':sum(c['rust_lines'] for c in crates),
            'whole_crates_replaced':0,'registered_native_kernels':len(project['modules']),
            'bounded_native_stores':sum(p['status']=='bounded_native_store' for p in profiles),
            'bounded_native_services':sum(p['status']=='bounded_native_service' for p in profiles),
            'bounded_native_owned_regions':sum(p['status']=='bounded_owned_region' for p in profiles),
            'native_profiles':profiles,
            'native_hia_source_files':len(hia_sources),
            'native_hia_source_lines':sum(len((root/p).read_bytes().splitlines()) for p in hia_sources),
            'native_hia_function_definitions':sum(len(re.findall(r'^fn ',(root/p).read_text(),re.M)) for p in hia_sources),
            'standalone_entrypoints':project.get('executables',{}),
            'recorded_fresh_compiler_observation':'hia/evidence/cold-core-loan-feature/observation.json',
            'recorded_github_ci_observation':'hia/evidence/ci-79b533f/observation.json',
            'client_bootstrap_tool_source_files_by_suffix':dict(sorted(extensions.items())),
            'open_completion_gates':gates,'crates':crates}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--require-complete',action='store_true')
    args=parser.parse_args(argv)
    result=inventory()
    text=json.dumps(result,sort_keys=True,indent=2)+'\n'
    if args.output:args.output.write_text(text)
    else:print(text,end='')
    return int(args.require_complete and not result['rewrite_complete'])

if __name__=='__main__':raise SystemExit(main())

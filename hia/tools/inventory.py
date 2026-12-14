"""Inventory the full rewrite denominator without equating kernels to crates."""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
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
    kernels={}
    for name,item in project['modules'].items():
        for source in item['sources']:
            p=root/source
            if not p.is_relative_to(root) or not p.is_file() or p.suffix!='.hepta':
                raise ValueError(f'Invalid HIA source: {source}')
        if not item['remaining']:raise ValueError('Kernel status cannot silently become complete')
        kernels.setdefault(item['legacy_crate'],[]).append(name)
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
        {'id':'secret-lifecycle-and-crypto','state':'open','reason':'Owned secret zeroization, crypto providers and persistent key custody are not replaced by byte validators.'},
        {'id':'durability-and-ha','state':'open','reason':'Journal, recovery, Raft and provider failure matrices require complete HIA implementations and execution.'},
        {'id':'clients-and-platform-bridges','state':'open','reason':'Android, Chromium, SDK/KMS bridges, clients and SQL lifecycle remain separate migration surfaces.'},
        {'id':'native-platform-matrix','state':'open','reason':'Current kernel backend is Linux x86-64; other supported product targets are not qualified.'},
        {'id':'compatibility-and-retirement','state':'open','reason':'Full compatibility acceptance and old-runtime retirement have not been executed.'},
    ]
    return {'schema':'heptabao.hia-migration-inventory.v1','rewrite_complete':False,
            'production_entrypoint_migrated':False,'workspace_crates':len(crates),
            'legacy_rust_files':sum(c['rust_files'] for c in crates),
            'legacy_rust_lines_including_tests':sum(c['rust_lines'] for c in crates),
            'whole_crates_replaced':0,'registered_native_kernels':len(project['modules']),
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

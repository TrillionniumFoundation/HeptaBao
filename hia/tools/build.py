"""Build the explicit HIA module set with Hepta's direct machine-code backend."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from .toolchain import HEPTA_COMMIT, REPOSITORY_ROOT, load_toolchain, verify_toolchain
from .native import _load_sources, LOANS, MAX_EXTENT


def _check_file_bindings(root, manifest_bytes, identities):
    """Refuse mixed module sources or changed inputs before publishing a receipt."""
    root = Path(root).resolve()
    if (root / 'hia/project.json').read_bytes() != manifest_bytes:
        raise ValueError('HIA project manifest changed during native build')
    observed = {}
    for identity in identities:
        path = Path(identity['path']).resolve()
        if not path.is_relative_to(root) or path.suffix != '.hepta':
            raise ValueError('Native build source is outside the project HIA profile')
        current = (identity['sha256'], identity['bytes'])
        if path in observed and observed[path] != current:
            raise ValueError('Native modules were built from different source snapshots')
        observed[path] = current
    for path, expected in observed.items():
        raw = path.read_bytes()
        if (hashlib.sha256(raw).hexdigest(), len(raw)) != expected:
            raise ValueError('Linked HIA source changed during native build')


def build(output, modules=None, toolchain=None):
    root=REPOSITORY_ROOT
    compiler=load_toolchain(toolchain)
    from hepta.hia_program_native import build_program_machine
    manifest_bytes=(root/'hia/project.json').read_bytes()
    manifest=json.loads(manifest_bytes)
    source_commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip()
    source_tree=subprocess.check_output(['git','rev-parse','HEAD^{tree}'],cwd=root,text=True).strip()
    initially_dirty=bool(subprocess.check_output(['git','status','--porcelain'],cwd=root,text=True).strip())
    if manifest['hepta_commit']!=HEPTA_COMMIT:raise ValueError('Project/compiler pin mismatch')
    selected=sorted(manifest['modules']) if modules is None else list(modules)
    if not selected or len(set(selected))!=len(selected) or set(selected)-set(manifest['modules']):
        raise ValueError('Expected unique module names from hia/project.json')
    output=Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    reports=[];identities=[]
    for name in selected:
        item=manifest['modules'][name]
        paths=[(root/path).resolve() for path in item['sources']]
        if any(not path.is_relative_to(root) or path.suffix!='.hepta' for path in paths):
            raise ValueError('Native build sources must be project HIA files')
        program,sources=_load_sources(paths)
        identities.extend(sources)
        functions={fn['name']:fn for fn in program.as_dict()['functions']}
        exports=item['exports']
        if len(set(exports))!=len(exports) or set(exports)-set(functions):raise ValueError('Invalid entrypoint list')
        byte_exports=tuple((symbol,MAX_EXTENT) for symbol in exports if any(p['type'] in LOANS for p in functions[symbol]['params']))
        artifact=output/f'heptabao_{name}.so'
        receipt=build_program_machine(program,artifact,linker='ld',foreign_buffer_exports=byte_exports)
        if not set(exports)<=set(receipt['exports']):raise ValueError('Native artifact omitted an entrypoint')
        reports.append({'module':name,'artifact':artifact.name,'public_api':exports,
                        'sources':[{**s,'path':str(Path(s['path']).relative_to(root))} for s in sources],
                        'core_sha256':program.sha256,'receipt':receipt})
    _check_file_bindings(root,manifest_bytes,identities)
    if subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip()!=source_commit:
        raise ValueError('Source commit changed during native build')
    verify_toolchain(compiler)
    result={'schema':'heptabao.hia-build.v1','hepta_commit':HEPTA_COMMIT,
            'source_commit':source_commit,'source_tree':source_tree,
            'source_dirty':initially_dirty or bool(subprocess.check_output(['git','status','--porcelain'],cwd=root,text=True).strip()),
            'source_unchanged_during_build':True,
            'manifest_sha256':hashlib.sha256(manifest_bytes).hexdigest(),
            'target':manifest['target'],'product_rewrite_complete':False,
            'production_entrypoint_migrated':False,'modules':reports}
    (output/'build.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    return result


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out',type=Path,required=True,help='New output directory; existing paths are never overwritten')
    parser.add_argument('--module',action='append')
    parser.add_argument('--toolchain',type=Path)
    args=parser.parse_args(argv)
    try:result=build(args.out,args.module,args.toolchain)
    except (ValueError,OSError,subprocess.SubprocessError) as error:parser.exit(1,f'Build failed: {error}\n')
    print(json.dumps({'modules':[r['module'] for r in result['modules']], 'output':str(args.out.resolve()),'hepta_commit':HEPTA_COMMIT},sort_keys=True))
    return 0

if __name__=='__main__':raise SystemExit(main())

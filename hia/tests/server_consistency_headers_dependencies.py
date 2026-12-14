"""Actual release sources for the original consistency-header Rust closure.

Every archive must match the current Cargo.lock SHA-256. The complete official
serde, serde_derive, serde_core, serde_json and base64 libraries are compiled;
no derive macro, JSON visitor, base64 codec or serde trait is substituted.
The verified existing JSON dependency set supplies only itoa/memchr/zmij.
serde_core is rebuilt with serde's required `result` feature, and serde_json is
rebuilt against that same core to keep the real trait graph coherent.

Build with --fetch into new output/source directories, then set
HEPTABAO_CONSISTENCY_HEADERS_DEPS. This recipe uses release archive identity,
not an assertion that a crate archive is identical to a Git checkout.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import tomllib
import urllib.request

from hia.tests.server_integrity_dependencies import compiler_identity, run, source_files, verify_source
from hia.tests.server_policy_constraints_oracle import verified_dependencies as verify_json_dependencies

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = 'heptabao.consistency-headers-oracle-dependencies.v1'
PINS = (
    ('unicode-ident', '1.0.24', (), ()),
    ('proc-macro2', '1.0.107', ('proc-macro',), ('unicode-ident',)),
    ('quote', '1.0.47', ('proc-macro',), ('proc-macro2',)),
    ('syn', '3.0.6', ('clone-impls', 'derive', 'parsing', 'printing', 'proc-macro'),
     ('proc-macro2', 'quote', 'unicode-ident')),
    ('serde_derive', '1.0.229', ('default',), ('proc-macro2', 'quote', 'syn')),
    ('serde_core', '1.0.229', ('std', 'result'), ()),
    ('serde', '1.0.229', ('default', 'std', 'derive', 'serde_derive'), ('serde_core', 'serde_derive')),
    ('serde_json', '1.0.151', ('default', 'std', 'raw_value', 'arbitrary_precision'),
     ('serde_core', 'itoa', 'memchr', 'zmij')),
    ('base64', '0.22.1', ('default', 'std', 'alloc'), ()),
)
EXTERNAL = ('itoa', 'memchr', 'zmij')


def artifact_name(name):
    return 'lib' + name.replace('-', '_') + ('.so' if name == 'serde_derive' else '.rlib')


def packages():
    locked = {(p['name'], p['version']): p for p in tomllib.loads((ROOT/'Cargo.lock').read_text())['package']}
    found = {}
    for name, version, *_ in PINS:
        item = locked.get((name, version))
        if not item or item.get('source') != 'registry+https://github.com/rust-lang/crates.io-index':
            raise RuntimeError('Consistency dependency disagrees with Cargo.lock: ' + name)
        found[name] = item
    return found


def build_dependencies(output, sources, rustc, json_dependencies, *, fetch=False):
    rustc = Path(rustc).resolve()
    identity = compiler_identity(rustc)
    common, common_identity = verify_json_dependencies(json_dependencies, rustc)
    output, sources = Path(output).resolve(), Path(sources).resolve()
    if output == sources or output in sources.parents or sources in output.parents:
        raise ValueError('Separate dependency output and source directories are required')
    if output.exists() and any(output.iterdir()):
        raise ValueError('Dependency output must be new or empty')
    output.mkdir(parents=True, exist_ok=True)
    sources.mkdir(parents=True, exist_ok=True)
    locked = packages()
    receipt = {}
    for name, version, features, dependencies in PINS:
        checksum = locked[name]['checksum']
        archive = sources/f'{name}-{version}.crate'
        url = f'https://static.crates.io/crates/{name}/{name}-{version}.crate'
        if not archive.exists():
            if not fetch:
                raise RuntimeError('Missing locked archive; use --fetch: ' + str(archive))
            with urllib.request.urlopen(url, timeout=60) as response:
                data = response.read()
            if sha256(data).hexdigest() != checksum:
                raise RuntimeError('Fetched archive checksum mismatch: ' + name)
            archive.write_bytes(data)
        files, manifest = source_files(archive, name, version, checksum)
        source = sources/f'{name}-{version}'
        if not source.exists():
            source.mkdir()
            for relative, data in files.items():
                target = source/relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
        verify_source(source, files)
        generated = output/(name+'-build')
        generated.mkdir()
        edition = manifest['package'].get('edition', '2015')
        env = dict(os.environ, RUSTC=str(rustc), OUT_DIR=str(generated),
            CARGO_MANIFEST_DIR=str(source), TARGET='x86_64-unknown-linux-gnu',
            HOST='x86_64-unknown-linux-gnu', OPT_LEVEL='2', PROFILE='release',
            CARGO_PKG_NAME=name, CARGO_PKG_VERSION=version,
            CARGO_PKG_VERSION_MAJOR=version.split('.')[0],
            CARGO_PKG_VERSION_MINOR=version.split('.')[1],
            CARGO_PKG_VERSION_PATCH=version.split('.')[2],
            CARGO_CFG_TARGET_ARCH='x86_64', CARGO_CFG_TARGET_OS='linux',
            CARGO_CFG_TARGET_ENV='gnu', CARGO_CFG_TARGET_POINTER_WIDTH='64')
        for feature in features:
            env['CARGO_FEATURE_'+feature.upper().replace('-', '_')] = '1'
        flags = []
        build = manifest['package'].get('build', 'build.rs' if 'build.rs' in files else False)
        if build:
            run([rustc, '--edition='+edition, source/build, '-o', generated/'build-script'], env=env, cwd=source)
            directives = run([generated/'build-script'], env=env, cwd=source)
            (generated/'build-output.txt').write_text(directives)
            for line in directives.splitlines():
                if line.startswith('cargo:rustc-cfg='):
                    flags += ['--cfg', line.partition('=')[2]]
                elif line.startswith('cargo:rustc-check-cfg='):
                    flags += ['--check-cfg', line.partition('=')[2]]
        proc_macro = bool(manifest.get('lib', {}).get('proc-macro'))
        if proc_macro != (name == 'serde_derive'):
            raise RuntimeError('Unexpected Rust crate kind: ' + name)
        artifact = output/artifact_name(name)
        command = [rustc, '--crate-name', name.replace('-', '_'),
            '--crate-type='+('proc-macro' if proc_macro else 'rlib'), '--edition='+edition,
            '-C', 'opt-level=2', '-C', 'strip=symbols',
            source/manifest.get('lib', {}).get('path', 'src/lib.rs'),
            '-L', 'dependency='+str(output), '-L', 'dependency='+str(common), '-o', artifact]
        for feature in features:
            command += ['--cfg', 'feature="'+feature+'"']
        for dependency in dependencies:
            base = common if dependency in EXTERNAL else output
            command += ['--extern', dependency.replace('-', '_')+'='+str(base/artifact_name(dependency))]
        run(command+flags, env=env, cwd=source)
        verify_source(source, files)
        receipt[name] = {'version': version, 'archive_url': url,
            'cargo_lock_checksum': checksum, 'archive_sha256': sha256(archive.read_bytes()).hexdigest(),
            'source_files': {relative: sha256(data).hexdigest() for relative, data in sorted(files.items())},
            'features': list(features), 'dependencies': list(dependencies), 'edition': edition,
            'crate_type': 'proc-macro' if proc_macro else 'rlib',
            'artifact_sha256': sha256(artifact.read_bytes()).hexdigest()}
        print('Built', name, version, flush=True)
    result = {'schema': SCHEMA, 'test_only': True, 'rustc': identity,
        'target': 'x86_64-unknown-linux-gnu', 'crates': receipt,
        'common_dependencies': {name: common_identity['crates'][name] for name in EXTERNAL},
        'common_receipt_sha256': sha256((common/'dependencies.json').read_bytes()).hexdigest(),
        'dependency_acquisition': 'Cargo.lock-verified official release archives'}
    (output/'dependencies.json').write_text(json.dumps(result, sort_keys=True, indent=2)+'\n')
    return result


def verified_dependencies(path, rustc, json_dependencies):
    path, rustc = Path(path).resolve(), Path(rustc).resolve()
    identity = compiler_identity(rustc)
    common, common_identity = verify_json_dependencies(json_dependencies, rustc)
    receipt = json.loads((path/'dependencies.json').read_text())
    if (receipt.get('schema'), receipt.get('test_only'), receipt.get('rustc'), receipt.get('target')) != (
            SCHEMA, True, identity, 'x86_64-unknown-linux-gnu'):
        raise RuntimeError('Consistency dependency receipt/compiler mismatch')
    if (receipt.get('common_dependencies') != {name: common_identity['crates'][name] for name in EXTERNAL}
            or receipt.get('common_receipt_sha256') != sha256((common/'dependencies.json').read_bytes()).hexdigest()):
        raise RuntimeError('Consistency dependency external identity changed')
    locked = packages()
    if set(receipt['crates']) != {row[0] for row in PINS}:
        raise RuntimeError('Consistency dependency coverage mismatch')
    for name, version, features, dependencies in PINS:
        item = receipt['crates'][name]
        if (item['version'], item['features'], item['dependencies'],
            item['archive_sha256'], item['cargo_lock_checksum']) != (
                version, list(features), list(dependencies), locked[name]['checksum'], locked[name]['checksum']):
            raise RuntimeError('Consistency dependency release identity mismatch: ' + name)
        if sha256((path/artifact_name(name)).read_bytes()).hexdigest() != item['artifact_sha256']:
            raise RuntimeError('Consistency dependency artifact changed: ' + name)
    return path, receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True)
    parser.add_argument('--sources', required=True)
    parser.add_argument('--rustc', required=True)
    parser.add_argument('--json-deps', required=True)
    parser.add_argument('--fetch', action='store_true')
    args = parser.parse_args()
    build_dependencies(args.output, args.sources, args.rustc, args.json_deps, fetch=args.fetch)


if __name__ == '__main__':
    main()

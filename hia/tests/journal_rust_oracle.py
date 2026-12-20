"""Build the complete original crate plus one append-only observation bridge.

No original method body is replaced. Registry archives are fetched only from
the official Cargo archive endpoint and checked against the original lockfile.
"""
from pathlib import Path, PurePosixPath
from hashlib import sha256
from concurrent.futures import ThreadPoolExecutor
import argparse
import io
import json
import os
import re
import stat
import subprocess
import tarfile
import time
import tomllib
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parent
BRIDGE = b'''
// Test-only observation bridge; the original backend above is unchanged.
impl FileBackend {
    pub fn journal_oracle_read(&self) -> Result<Vec<u8>, BackendError> {
        self.read_artifact(JOURNAL_LEAF)
    }
}
'''


def digest(raw):
    return sha256(raw).hexdigest()


def identity(path):
    raw = path.read_bytes()
    return {'path': str(path), 'bytes': len(raw), 'sha256': digest(raw)}


def source_identities(repo):
    selected = {repo / 'Cargo.toml', repo / 'Cargo.lock'}
    selected.update((repo / 'crates').rglob('Cargo.toml'))
    selected.update((repo / 'crates').rglob('*.rs'))
    return {str(p.relative_to(repo)): {'bytes': p.stat().st_size,
                                     'sha256': digest(p.read_bytes())}
            for p in sorted(selected)}


def fetch_archives(repo, cache):
    lock = (repo / 'Cargo.lock').read_bytes()
    packages = tomllib.loads(lock.decode())['package']
    by_name = {}
    for package in packages:
        by_name.setdefault(package['name'], []).append(package)
    todo = list(by_name['heptabao-durable-service'])
    assert len(todo) == 1
    reached = {}
    while todo:
        package = todo.pop()
        key = (package['name'], package['version'], package.get('source', ''))
        if key in reached:
            continue
        reached[key] = package
        for text in package.get('dependencies', []):
            fields = text.split()
            candidates = by_name[fields[0]]
            if len(fields) > 1 and fields[1][0].isdigit():
                candidates = [p for p in candidates if p['version'] == fields[1]]
            if len(candidates) != 1:
                raise ValueError('Ambiguous original Cargo.lock dependency: ' + text)
            todo.extend(candidates)
    backend_closure_count = len(reached)
    # Cargo resolves the whole locked workspace even when one package is built.
    # Directory sources make that resolution independent of a registry index.
    reached = {(p['name'], p['version'], p.get('source', '')): p for p in packages}
    cache.mkdir(parents=True, exist_ok=True)
    def fetch(item):
        key, package = item
        if package['source'] != 'registry+https://github.com/rust-lang/crates.io-index':
            raise ValueError('Unsupported original locked source: ' + package['source'])
        name, version = key[:2]
        if not re.fullmatch(r'[A-Za-z0-9_-]+', name) or not re.fullmatch(r'[A-Za-z0-9.+_-]+', version):
            raise ValueError('Unsafe original package name or version')
        target = cache / f'{name}-{version}.crate'
        expected = package['checksum']
        url = f'https://static.crates.io/crates/{name}/{name}-{version}.crate'
        downloaded = False
        if not target.exists():
            with urllib.request.urlopen(url, timeout=60) as response:
                raw = response.read()
            if digest(raw) != expected:
                raise ValueError('Registry checksum mismatch: ' + str(target))
            temporary = cache / ('.journal-' + uuid.uuid4().hex)
            try:
                with temporary.open('xb') as handle:
                    handle.write(raw)
                try:
                    os.link(temporary, target)
                    downloaded = True
                except FileExistsError:
                    pass
            finally:
                temporary.unlink(missing_ok=True)
        actual = identity(target)
        if actual['sha256'] != expected:
            raise ValueError('Existing archive differs from original lock: ' + str(target))
        return {**actual, 'source': url, 'lockfile_checksum': expected,
                'downloaded_this_run': downloaded}
    registry = [item for item in sorted(reached.items()) if 'source' in item[1]]
    with ThreadPoolExecutor(max_workers=4) as workers:
        records = list(workers.map(fetch, registry))
    if (repo / 'Cargo.lock').read_bytes() != lock:
        raise ValueError('Cargo.lock drift during dependency download')
    report = {'schema': 'heptabao.journal.original-rust-archives.v1',
              'lockfile_sha256': digest(lock), 'package_closure': len(reached),
              'selected_backend_package_closure': backend_closure_count,
              'archives': records}
    (ROOT / 'oracle-registry-archives.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return report


def materialize_vendor(archives, destination):
    """Extract only lock-verified regular crate members into an owned directory."""
    destination.mkdir(mode=0o700)
    records = []
    total_bytes = total_files = 0
    for archive in archives['archives']:
        path = Path(archive['path'])
        raw = path.read_bytes()
        if len(raw) != archive['bytes'] or digest(raw) != archive['lockfile_checksum']:
            raise ValueError('Registry archive changed before vendoring: ' + str(path))
        prefix = path.name.removesuffix('.crate')
        package = destination / prefix
        package.mkdir(mode=0o700)
        files = {}
        with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as tar:
            for member in tar:
                relative = PurePosixPath(member.name)
                if relative.is_absolute() or '..' in relative.parts or not relative.parts or relative.parts[0] != prefix:
                    raise ValueError('Crate member escapes its locked package: ' + member.name)
                components = relative.parts[1:]
                if not components:
                    if member.isdir(): continue
                    raise ValueError('Crate package root is not a directory')
                name = '/'.join(components)
                if name == '.cargo-checksum.json':
                    raise ValueError('Crate archive contains a generated checksum manifest')
                target = package.joinpath(*components)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True, mode=0o700)
                    continue
                if not member.isfile():
                    raise ValueError('Crate member is not an ordinary file: ' + member.name)
                if name in files:
                    raise ValueError('Duplicate crate member: ' + member.name)
                total_bytes += member.size
                total_files += 1
                if total_bytes > 2 * 1024**3 or total_files > 200000:
                    raise ValueError('Verified vendor extraction exceeds its resource profile')
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                with tar.extractfile(member) as source, target.open('xb') as output:
                    hasher = sha256(); copied = 0
                    while chunk := source.read(1024 * 1024):
                        output.write(chunk); hasher.update(chunk); copied += len(chunk)
                    if copied != member.size:
                        raise ValueError('Truncated crate member: ' + member.name)
                target.chmod(0o700 if member.mode & 0o111 else 0o600)
                files[name] = hasher.hexdigest()
        checksum = {'files': dict(sorted(files.items())), 'package': archive['lockfile_checksum']}
        checksum_raw = (json.dumps(checksum, sort_keys=True, separators=(',', ':')) + '\n').encode()
        checksum_path = package / '.cargo-checksum.json'
        with checksum_path.open('xb') as output:
            output.write(checksum_raw)
        records.append({'package': prefix, 'archive_sha256': archive['lockfile_checksum'],
                        'file_count': len(files), 'checksum_manifest_bytes': len(checksum_raw),
                        'checksum_manifest_sha256': digest(checksum_raw)})
    report = {'schema': 'heptabao.journal.verified-vendor.v1', 'path': str(destination),
              'locked_registry_packages': len(records), 'ordinary_files': total_files,
              'expanded_bytes': total_bytes, 'packages': records}
    verify_vendor(report)
    return report


def verify_vendor(report):
    """Re-read the complete extracted source, including each generated checksum."""
    root = Path(report['path'])
    if {p.name for p in root.iterdir()} != {r['package'] for r in report['packages']}:
        raise ValueError('Vendor package set changed')
    for record in report['packages']:
        package = root / record['package']
        if not stat.S_ISDIR(package.lstat().st_mode):
            raise ValueError('Vendor package directory changed type')
        checksum_path = package / '.cargo-checksum.json'
        if not stat.S_ISREG(checksum_path.lstat().st_mode):
            raise ValueError('Vendor checksum is no longer a regular file')
        raw = checksum_path.read_bytes()
        if len(raw) != record['checksum_manifest_bytes'] or digest(raw) != record['checksum_manifest_sha256']:
            raise ValueError('Vendor checksum manifest changed')
        checksums = json.loads(raw)
        if checksums['package'] != record['archive_sha256'] or len(checksums['files']) != record['file_count']:
            raise ValueError('Vendor package checksum changed')
        observed = {}
        for path in package.rglob('*'):
            mode = path.lstat().st_mode
            if stat.S_ISDIR(mode): continue
            if not stat.S_ISREG(mode): raise ValueError('Nonregular file introduced in vendor source')
            name = path.relative_to(package).as_posix()
            if name != '.cargo-checksum.json': observed[name] = digest(path.read_bytes())
        if observed != checksums['files']:
            raise ValueError('Vendored original source changed: ' + record['package'])


def cargo_home_observation(cargo_home):
    """Accept only the actual pinned Cargo housekeeping files, never sources."""
    allowed = {'.global-cache', '.package-cache', '.package-cache-mutate', 'config.toml', 'registry'}
    entries = {p.name for p in cargo_home.iterdir()}
    if not entries <= allowed:
        raise ValueError('Unexpected entry in the originally empty Cargo home')
    observed = []
    for name in sorted(entries - {'registry'}):
        path = cargo_home / name
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError('Cargo housekeeping entry changed type')
        raw = path.read_bytes()
        if name in {'.package-cache', '.package-cache-mutate'} and raw:
            raise ValueError('Cargo lock file is not empty')
        if name == '.global-cache' and not raw.startswith(b'SQLite format 3\x00'):
            raise ValueError('Cargo global cache is not its metadata database')
        observed.append({'path': name, 'bytes': len(raw), 'sha256': digest(raw)})
    registry = cargo_home / 'registry'
    if 'registry' in entries:
        if not stat.S_ISDIR(registry.lstat().st_mode) or {p.name for p in registry.iterdir()} != {'CACHEDIR.TAG'}:
            raise ValueError('Offline directory build created registry content beyond its directory marker')
        marker = registry / 'CACHEDIR.TAG'
        expected_marker = (b'Signature: 8a477f597d28d172789f06886806bc55\n'
                           b'# This file is a cache directory tag created by cargo.\n'
                           b'# For information about cache directory tags see https://bford.info/cachedir/\n')
        if not stat.S_ISREG(marker.lstat().st_mode) or marker.read_bytes() != expected_marker:
            raise ValueError('Unexpected Cargo cache directory marker')
        observed.append({'path': 'registry/CACHEDIR.TAG', 'bytes': len(expected_marker),
                         'sha256': digest(expected_marker)})
    return {'final_entries': sorted(entries), 'housekeeping_files': observed,
            'registry_directory_present': 'registry' in entries, 'registry_index_present': False,
            'registry_archives_present': False, 'registry_source_present': False,
            'git_directory_present': False}


def build(repo, rustc, archives, label, resume=False, attempt=None):
    setup_started = time.monotonic()
    before = source_identities(repo)
    bridge_source = ROOT / 'durable_journal_rust_oracle.rs'
    bridge_raw = bridge_source.read_bytes()
    original_path = repo / 'crates/heptabao-durable-service/src/backend.rs'
    original = original_path.read_bytes()
    source = ROOT / ('oracle-source-' + label)
    if source.exists() and not resume: raise FileExistsError(source)
    if not source.exists():
        subprocess.run(['git', 'clone', '--quiet', '--no-hardlinks', str(repo), str(source)], check=True)
    copied_path = source / original_path.relative_to(repo)
    expected = dict(before)
    expected[str(copied_path.relative_to(source))] = {
        'bytes': len(original + BRIDGE), 'sha256': digest(original + BRIDGE)}
    actual = source_identities(source)
    if actual == before: copied_path.write_bytes(original + BRIDGE)
    elif not resume or actual != expected:
        raise ValueError('Original Rust source clone differs')
    if source_identities(source) != expected:
        raise ValueError('Test-only bridge changed another original source')
    target = ROOT / ('oracle-target-' + label)
    target_existed = target.exists()
    if target_existed and not resume:
        raise FileExistsError('Fresh original build target already exists: ' + str(target))
    cargo = rustc.with_name('cargo')
    log_label = attempt or label
    vendor = materialize_vendor(archives, ROOT / ('oracle-vendor-' + log_label))
    cargo_home = ROOT / ('oracle-cargo-home-' + log_label)
    cargo_home.mkdir(mode=0o700)
    initial_home_entries = list(cargo_home.iterdir())
    if initial_home_entries:
        raise ValueError('Cargo home was not empty before creating its source configuration')
    config = cargo_home / 'config.toml'
    config_raw = ('[source.crates-io]\nreplace-with = "journal-verified-vendor"\n'
                  '[source.journal-verified-vendor]\ndirectory = ' + json.dumps(vendor['path']) + '\n'
                  '[net]\noffline = true\n').encode()
    with config.open('xb') as output: output.write(config_raw)
    env = {**os.environ, 'RUSTC': str(rustc), 'CARGO_TARGET_DIR': str(target),
           'CARGO_HOME': str(cargo_home),
           'CARGO_BUILD_JOBS': '1', 'CARGO_NET_OFFLINE': 'true',
           'PYTHONDONTWRITEBYTECODE': '1'}
    os.nice(10)
    started = time.monotonic()
    commands = []

    def run(argv, name, cwd=source):
        log = ROOT / name
        with log.open('xb') as output:
            result = subprocess.run(argv, cwd=cwd, env=env, stdout=output,
                                    stderr=subprocess.STDOUT, timeout=1200)
        commands.append({'argv': list(map(str, argv)), 'returncode': result.returncode,
                         'log': identity(log)})
        if result.returncode:
            print(log.read_text(errors='replace')[-12000:], flush=True)
            raise RuntimeError(f'Original Rust build/test failed ({result.returncode}): {log}')
        return log.read_text(errors='replace')

    run([str(cargo), '--config', str(config), 'build', '--locked', '--offline', '--jobs', '1', '-p',
         'heptabao-durable-service', '--message-format=json'], 'oracle-build-' + log_label + '.log')
    rlibs = list((target / 'debug/deps').glob('libheptabao_durable_service-*.rlib'))
    if len(rlibs) != 1:
        raise ValueError('Expected exactly one built original crate: ' + repr(rlibs))
    executable = ROOT / 'durable-journal-rust-oracle'
    run([str(rustc), '--edition=2024', str(bridge_source), '-L',
         'dependency=' + str(target / 'debug/deps'), '--extern',
         'heptabao_durable_service=' + str(rlibs[0]), '-o', str(executable)],
        'oracle-adapter-' + log_label + '.log', ROOT)
    test_log = run([str(cargo), '--config', str(config), 'test', '--locked', '--offline', '--jobs', '1', '-p',
                    'heptabao-durable-service', '--lib', 'backend::tests::', '--', '--nocapture'],
                   'oracle-original-tests-' + log_label + '.log')
    matches = re.findall(r'test result: ok\. (\d+) passed; 0 failed;', test_log)
    if len(matches) != 1 or int(matches[0]) < 1:
        raise ValueError('Original backend regression selection did not pass')
    if source_identities(repo) != before or source_identities(source) != expected:
        raise ValueError('Original Rust source changed during compilation')
    if bridge_source.read_bytes() != bridge_raw:
        raise ValueError('Rust wire adapter changed during compilation')
    verify_vendor(vendor)
    if config.read_bytes() != config_raw:
        raise ValueError('Cargo source replacement configuration changed')
    home_observation = cargo_home_observation(cargo_home)
    report = {'schema': 'heptabao.journal.original-rust-oracle.v1',
              'status': 'ORIGINAL_RUST_METHODS_COMPILED_AND_REGRESSIONS_PASSED',
              'original_source': str(repo), 'compiled_source': str(source),
              'original_source_identities': before,
              'appended_test_bridge': BRIDGE.decode(),
              'compiled_backend': identity(copied_path),
              'original_backend_sha256': digest(original),
              'original_prefix_exact': copied_path.read_bytes() == original + BRIDGE,
              'wire_adapter': identity(bridge_source), 'executable': identity(executable),
              'builder': identity(Path(__file__).resolve()),
              'rlib': identity(rlibs[0]), 'rustc': identity(rustc),
              'rustc_version': subprocess.check_output([str(rustc), '--version'], text=True).strip(),
              'rustc_verbose_version': subprocess.check_output([str(rustc), '-vV'], text=True),
              'methods': ['FileBackend::initialize_empty', 'FileBackend::load', 'FileBackend::publish_checkpoint', 'FileBackend::restore_profile', 'FileBackend::staged_restore_replacement', 'FileBackend::staged_restore_commitments', 'FileBackend::finish_restore', 'FileBackend::append_journal', 'FileBackend::truncate_journal',
                          'FileBackend::read_artifact(JOURNAL_LEAF)', 'FileBackend::close'],
              'constructor': 'original FileBackend::open and FileBackend::create_new, including stale-temp cleanup',
              'native_constructor_scope': 'fixed native open/create_new root, cleanup and empty-directory profile with explicit three-artifact initialization, load and compare-and-publish checkpoint; verified descriptor identity, staged replacement/commitment queries and physical finish_restore publication; full backend remains outside this fragment',
              'original_backend_tests_passed': int(matches[0]),
              'archives': archives, 'verified_vendor': vendor, 'commands': commands,
              'cargo_home': {'path': str(cargo_home), 'initial_entries': [],
                  'configuration': identity(config), 'configuration_text': config_raw.decode(),
                  **home_observation,
                  'CARGO_NET_OFFLINE': env['CARGO_NET_OFFLINE'],
                  'target_was_reused': target_existed},
              'elapsed_seconds': time.monotonic() - started,
              'setup_and_build_elapsed_seconds': time.monotonic() - setup_started}
    (ROOT / 'oracle-identity.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'executable': str(executable), 'sha256': report['executable']['sha256'],
                      'original_backend_tests_passed': int(matches[0])}), flush=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, default=ROOT / 'HeptaBao')
    parser.add_argument('--rustc', type=Path, required=True)
    parser.add_argument('--registry-cache', type=Path, required=True)
    parser.add_argument('--fetch-only', action='store_true')
    parser.add_argument('--label', default='third')
    parser.add_argument('--resume', action='store_true')
    parser.add_argument('--attempt')
    args = parser.parse_args()
    archives = fetch_archives(args.repo.resolve(), args.registry_cache.resolve())
    if args.fetch_only:
        print(json.dumps({'archives': len(archives['archives']),
                          'downloaded': sum(a['downloaded_this_run'] for a in archives['archives'])}), flush=True)
    else:
        if not re.fullmatch(r'[a-z0-9-]+', args.label): raise ValueError('invalid build label')
        if args.resume and not args.attempt: raise ValueError('resume requires a fresh log attempt')
        if args.attempt and not re.fullmatch(r'[a-z0-9-]+', args.attempt): raise ValueError('invalid attempt')
        build(args.repo.resolve(), args.rustc.resolve(), archives, args.label, args.resume, args.attempt)


if __name__ == '__main__':
    main()

"""Unchanged whole domain/json.rs, actual decode_with_policy(..., LastWins).

Every input value is parsed by the original Rust decoder, including overwritten
values. The existing real-Value observer obtains surviving numeric lexemes from
serde_json's actual BTreeMap<String,&RawValue> deserializer, which retains the
last raw value for a decoded key. No Python payload decoding or substitute
serde/Value/Number/zeroize implementation is introduced.
"""
from hashlib import sha256
import os
from pathlib import Path
import shutil
import tempfile

from hia.tests.domain_json_rust_oracle import (
    ROOT, MAIN as REJECT_MAIN, DomainJsonRustOracle,
    verify_json_dependencies, verify_zeroize_dependencies,
)

OLD_CALL = 'match original::decode(&bytes) {'
NEW_CALL = 'match original::decode_with_policy(&bytes, original::DuplicatePolicy::LastWins) {'
assert REJECT_MAIN.count(OLD_CALL) == 1
MAIN = REJECT_MAIN.replace(OLD_CALL,NEW_CALL,1).replace(
    '// Reject already guaranteed decoded-key uniqueness. Actual Value\n            // chooses the key/value tree; RawValue supplies only token ranges.',
    '// Actual LastWins Value chooses the final key/value tree. Official\n            // BTreeMap RawValue deserialization supplies the last token ranges.',1)


class DomainJsonLastWinsRustOracle(DomainJsonRustOracle):
    def __init__(self,rustc=None,dependencies=None,zeroize_dependencies=None):
        selected=rustc or os.environ.get('HEPTABAO_RUSTC') or shutil.which('rustc')
        deps=dependencies or os.environ.get('HEPTABAO_CONSTRAINTS_RUST_DEPS')
        zeroize=zeroize_dependencies or os.environ.get('HEPTABAO_PLUGIN_MANIFEST_DEPS')
        if not selected or not deps or not zeroize:
            raise RuntimeError('LastWins original Rust oracle requires the same explicit Rust/serde_json/zeroize dependency environment as Reject')
        self.rustc=Path(selected).resolve()
        self.rust_version=self._run([self.rustc,'--version']).strip()
        if not self.rust_version.startswith('rustc 1.95.0 '):
            raise RuntimeError('LastWins original-source oracle requires Rust 1.95.0')
        deps,json_identity=verify_json_dependencies(deps,self.rustc)
        zeroize,zeroize_identity=verify_zeroize_dependencies(zeroize,self.rustc)
        self.temporary=tempfile.TemporaryDirectory(prefix='heptabao-domain-json-lastwins-rust-')
        work=Path(self.temporary.name)
        try:
            source=(ROOT/'crates/heptabao-domain/src/json.rs').read_bytes()
            (work/'original.rs').write_bytes(source)
            (work/'main.rs').write_text(MAIN)
            self.executable=work/'oracle'
            self._run([self.rustc,'--edition=2024','-C','opt-level=2','-A','dead_code',work/'main.rs',
                       '--extern','serde='+str(deps/'libserde_core.rlib'),
                       '--extern','serde_json='+str(deps/'libserde_json.rlib'),
                       '--extern','zeroize='+str(zeroize/'libzeroize.rlib'),
                       '-L','dependency='+str(deps),'-L','dependency='+str(zeroize),'-o',self.executable])
            if (work/'original.rs').read_bytes()!=source:
                raise RuntimeError('Original JSON source changed during LastWins oracle compilation')
            self.identity={'schema':'heptabao.domain-json-lastwins-original-rust-oracle.v1','test_only':True,
                'rustc':self.rust_version,'original_source_sha256':sha256(source).hexdigest(),
                'original_source_copied_in_full':True,'original_business_functions_modified':False,
                'json_dependencies':json_identity,'zeroize_dependencies':zeroize_identity,
                'serde_extern_alias':'official serde_core artifact with actual serde_json traits',
                'admission_function':'original::decode_with_policy','duplicate_policy':'LastWins',
                'real_serde_json_value':True,'raw_value_last_occurrences_used_only_for_lexeme_observation':True,
                'lifecycle_equivalence_claimed':False,'base_observer_sha256':sha256(REJECT_MAIN.encode()).hexdigest(),
                'observer_sha256':sha256(MAIN.encode()).hexdigest(),
                'executable_sha256':sha256(self.executable.read_bytes()).hexdigest()}
        except BaseException:
            self.close()
            raise

"""Resolve the new Rust dependencies once per run. No compilation or private configuration.

Rust's upstream BLAKE3 context helper takes a Rust str. The native VLESS peer
uses a Go string containing arbitrary bytes. Expose a second, byte-taking
entry in an isolated copy. No registry edits, UTF-8 coercions or crypto changes.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tomllib

ROOT=Path(__file__).resolve().parents[1]
VERSION='1.8.5'
STAMP='# sb-rust r23 local BLAKE3 adapter'
LOCAL=ROOT/'target'/'r23-blake3'
def add_bytes(source):
    signature='pub fn hash_derive_key_context(context: &str) -> ContextKey {'
    if source.count(signature)!=1:
        raise RuntimeError('Unrecognised BLAKE3 context API')
    i=source.index(signature)
    j=source.index('\n}',i)+2
    fn=source[i:j]
    if fn.count('context.as_bytes()')!=1 or 'DERIVE_KEY_CONTEXT' not in fn:
        raise RuntimeError('Unrecognised upstream context implementation')
    raw=fn.replace(signature,'pub fn hash_derive_key_context_bytes(context: &[u8]) -> ContextKey {').replace('context.as_bytes()', 'context')
    return source[:j]+'\n\n/// SB-Rust interoperability adapter for binary contexts.\n'+raw+source[j:]

def metadata(*args):
    return json.loads(subprocess.check_output(['cargo','metadata','--format-version','1',*args],cwd=ROOT))
def package(data):
    (pkg,)=[p for p in data['packages'] if p['name']=='blake3' and p['version']==VERSION]
    return pkg

def prepare(locked):
    os.chdir(ROOT)
    config=ROOT/'Cargo.toml'
    original=config.read_text(encoding='utf8')
    if STAMP in original:
        installed=package(metadata('--locked'))
        if Path(installed['manifest_path']).resolve().parent!=LOCAL.resolve():
            raise RuntimeError('unexpected BLAKE3 local path')
        return
    info=metadata(*(['--locked'] if locked else []))
    item=package(info)
    if not (item['source'] or '').startswith('registry+'):
        raise RuntimeError('BLAKE3 must originate in the Cargo registry')
    directory=Path(item['manifest_path']).resolve().parent
    lock=(ROOT/'Cargo.lock').read_text(encoding='utf8')
    (record,)=[p for p in tomllib.loads(lock)['package'] if p['name']=='blake3' and p['version']==VERSION]
    print('Cargo verified registry BLAKE3',VERSION,record['checksum'],flush=True)
    if LOCAL.exists():
        raise RuntimeError('use a clean target directory for dependency preparation')
    LOCAL.parent.mkdir(exist_ok=True)
    shutil.copytree(directory,LOCAL,ignore=shutil.ignore_patterns('.cargo-ok','.cargo-checksum.json','.git'))
    module=LOCAL/'src'/'hazmat.rs'
    source=module.read_text(encoding='utf8')
    adapted=add_bytes(source)
    module.chmod(0o644)
    module.write_text(adapted,encoding='utf8')
    print('BLAKE3 byte-context adapter',hashlib.sha256(adapted.encode()).hexdigest())
    # Only in a disposable build checkout, alongside existing registry overrides.
    suffix='\n'+STAMP+'\n[patch.crates-io.blake3]\npath = "target/r23-blake3"\n'
    try:
        config.write_text(original+suffix,encoding='utf8')
        result=package(metadata('--offline'))
        if Path(result['manifest_path']).resolve().parent!=LOCAL.resolve():
            raise RuntimeError('BLAKE3 adaptation did not take effect')
        metadata('--locked','--offline')
    except BaseException:
        config.write_text(original,encoding='utf8')
        (ROOT/'Cargo.lock').write_text(lock,encoding='utf8')
        raise
if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--locked',action='store_true',help='use the shared registry Cargo.lock from the resolver job')
    prepare(p.parse_args().locked)

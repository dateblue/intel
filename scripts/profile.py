"""Offline checks used before the build."""
import pathlib,json,tomllib
root=pathlib.Path(__file__).resolve().parents[1]
for f in (root/'examples').glob('*.json'):
    json.loads(f.read_text(encoding="utf-8"))
for p in tomllib.loads((root/'Cargo.lock').read_text(encoding="utf-8"))['package']:
    assert not any(s in p['name'].lower() for s in ('naive','cronet')),p['name']
for p in ('go.mod','go.sum','go.work'):
    assert not (root/p).exists()
assert not list(root.glob('**/*.go'))
assert (root/'yacd/index.html').exists()
assert 'net.sbx.rust' in (root/'android/AndroidManifest.xml').read_text(encoding="utf-8")
assert 'sb-direct' in (root/'src/config.rs').read_text(encoding="utf-8")
print('R2.1 source audit passed')

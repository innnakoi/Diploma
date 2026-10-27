import hashlib, json
from pathlib import Path
def sha256(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''): h.update(block)
    return h.hexdigest()
def seal(root):
    root=Path(root)
    entries=[{'path':p.relative_to(root).as_posix(),'size':p.stat().st_size,'sha256':sha256(p)}
             for p in sorted(root.rglob('*')) if p.is_file() and p.name!='manifest.json']
    (root/'manifest.json').write_text(json.dumps({'algorithm':'SHA256','files':entries},indent=2),encoding='utf-8')
def verify(root):
    root=Path(root).resolve(); errors=[]
    data=json.loads((root/'manifest.json').read_text(encoding='utf-8'))
    expected=set()
    for e in data['files']:
        p=(root/e['path']).resolve()
        if not p.is_relative_to(root): errors.append('unsafe path'); continue
        if e['path'] in expected: errors.append('duplicate: '+e['path'])
        expected.add(e['path'])
        if not p.is_file(): errors.append('missing: '+e['path'])
        elif p.stat().st_size!=e['size'] or sha256(p)!=e['sha256']: errors.append('changed: '+e['path'])
    actual={p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file() and p.name!='manifest.json'}
    errors.extend('unexpected: '+p for p in sorted(actual-expected))
    return errors

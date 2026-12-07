"""Add the opt-in ingress guard without replacing existing panel or site policy."""
import copy
import hashlib
import io
import json
from pathlib import Path
import shutil
import sys
import tarfile
import zipfile

base, output = map(Path, sys.argv[1:])
expected = '2be705495dc42132d5678f2c8e26ea87398795a3834a1408e0236da38c51048d'
assert hashlib.sha256(base.read_bytes()).hexdigest() == expected
repo = Path(__file__).parents[1]
added = ['script/bt_origin_miss_guard.lua', 'script/bt_install_origin_miss_guard.py']
output.mkdir(exist_ok=False)
result = io.BytesIO()
with tarfile.open(base) as src, tarfile.open(fileobj=result, mode='w:gz') as dst:
    for member in src.getmembers():
        data = src.extractfile(member).read() if member.isfile() else None
        if member.name == 'panel6_clean.zip':
            packed = io.BytesIO()
            with zipfile.ZipFile(io.BytesIO(data)) as zin, zipfile.ZipFile(packed, 'w') as zout:
                assert not set(added) & set(zin.namelist())
                for info in zin.infolist():
                    zout.writestr(info, zin.read(info))
                for name in added:
                    content = (repo / 'panel' / name).read_bytes().replace(b'\r\n', b'\n')
                    if name.endswith('.py'):
                        compile(content, name, 'exec')
                    info = zipfile.ZipInfo(name)
                    info.create_system = 3
                    info.external_attr = 0o100644 << 16
                    info.compress_type = zipfile.ZIP_DEFLATED
                    zout.writestr(info, content)
            data = packed.getvalue()
        info = copy.copy(member)
        if data is not None:
            info.size = len(data)
        dst.addfile(info, io.BytesIO(data) if data is not None else None)
archive = output / base.name
archive.write_bytes(result.getvalue())
with tarfile.open(base) as a, tarfile.open(archive) as b:
    assert a.getnames() == b.getnames()
    for member in a.getmembers():
        if not member.isfile():
            continue
        x, y = a.extractfile(member).read(), b.extractfile(member.name).read()
        if member.name != 'panel6_clean.zip':
            assert x == y
        else:
            with zipfile.ZipFile(io.BytesIO(x)) as za, zipfile.ZipFile(io.BytesIO(y)) as zb:
                assert set(zb.namelist()) - set(za.namelist()) == set(added)
                assert all(za.read(n) == zb.read(n) for n in za.namelist())
digest = hashlib.sha256(archive.read_bytes()).hexdigest()
(output / 'SHA256SUMS').write_text(digest + '  ' + archive.name + '\n', encoding='ascii')
(output / 'build-manifest.json').write_text(json.dumps({'base_sha256': expected, 'sha256': digest, 'added_zip_entries': added, 'all_existing_files_unchanged': True}, indent=2))
for name in ['install.sh', 'bt-nginx-availability-check', 'bt-nginx-availability.service', 'bt-nginx-availability.timer']:
    shutil.copy2(base.parent / name, output / name)
assert b'\r' not in (output / 'install.sh').read_bytes()
print('PASS: two opt-in tools added; all pre-existing files preserved; SHA256=' + digest)

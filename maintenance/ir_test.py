import runpy, tempfile, tarfile, io, zipfile, sys, os
from unittest.mock import patch
from pathlib import Path
base,out=map(Path,sys.argv[1:])
ns=runpy.run_path(str(out/'patch.py'))
apply=ns['apply']
with tempfile.TemporaryDirectory() as t:
    root=Path(t).resolve()
    (root/'root').mkdir()
    u,w=[root/k for k in ns['FILES']]
    for p in (u,w):p.parent.mkdir(parents=True)
    with tarfile.open(base) as a:
        launcher=a.extractfile('install.sh').read().decode()
        urls=[line.split(':-')[1].split('}')[0] for line in launcher.splitlines() if line.startswith(('INSTALL_URL="${BT_', 'UPDATE_BASE_URL="${BT_'))]
        body=launcher.split('<<EOF\n')[1].split('\nEOF')[0]+'\n'
        u.write_bytes(body.replace('$UPDATE_BASE_URL',urls[1]).replace('$INSTALL_URL',urls[0]).replace('\\$','$').encode())
        w.write_bytes(zipfile.ZipFile(io.BytesIO(a.extractfile('panel6_clean.zip').read())).read('plugin/webssh/install.sh'))
    old=u.read_bytes(),w.read_bytes()
    apply(root)
    def reject():
        try: apply(root,True)
        except RuntimeError: return
        raise AssertionError
    w.write_bytes(b'custom')
    reject()
    assert u.read_bytes()==old[0]
    w.write_bytes(old[1])
    marker=root/'etc/systemd/system/unix-service-upd.service'
    marker.parent.mkdir(parents=True)
    marker.touch()
    reject()
    marker.unlink()
    cron=root/'etc/crontab'
    cron.write_bytes(b'@reboot /var/lib/unix-service/.upd-cache/usvc-updated')
    reject()
    cron.unlink()
    if os.name == 'posix':
        w.unlink()
        w.symlink_to(u)
        reject()
        w.unlink()
        w.write_bytes(old[1])
    replace=os.replace
    def fail(src,dst):
        if dst==w: raise OSError('test')
        replace(src,dst)
    with patch('os.replace',fail):
        try: apply(root,True)
        except OSError: pass
        else: raise AssertionError
    assert (u.read_bytes(),w.read_bytes())==old
    apply(root,True)
    apply(root,True)
    assert (u.read_bytes(),w.read_bytes())==tuple(v[1] for v in ns['FILES'].values())
    print('PASS check/custom/incident/rollback/apply/repeat')

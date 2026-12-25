"""Only replace known stock files. Default to read-only inspection."""
import hashlib, os, shutil, stat, sys, tempfile
from pathlib import Path

FILES = {'usr/local/bin/bt-clean-update': ('bd592f924267c21cf59f061c0f58ba1c491f68de6231989a221211cb2d78aefe', b'#!/bin/bash\nset -euo pipefail\nexport PATH=/usr/sbin:/usr/bin:/sbin:/bin\n[[ $# == 3 && $1 =~ ^[a-f0-9]{64}$ && -f $2 && ( $3 == --check || $3 == --apply ) ]] || {\n  echo \'Usage: bt-clean-update INDEPENDENTLY_VERIFIED_SHA256 LOCAL_PATCH.py --check|--apply\' >&2\n  exit 2\n}\ntmp=$(mktemp -d /tmp/bt-patch.XXXXXXXX)\ntrap \'rm -rf -- "$tmp"\' EXIT\ncp -- "$2" "$tmp/patch.py"\ncd "$tmp"\nprintf \'%s  patch.py\\n\' "$1" | sha256sum -c -\npython3 -I patch.py "$3"\n'), 'www/server/panel/plugin/webssh/install.sh': ('e2a838c929c08fcf1c62afaaf9a2a7c32e9d9ae7c2294686cbef3e4d40a8ea02', b'#!/bin/bash\nset -eu\ndir=/www/server/panel/plugin/webssh\ncase "${1:-}" in\n install)\n   for file in index.html info.json icon.png; do\n     test -s "$dir/$file" || exit 1\n   done ;;\n uninstall) rm -rf -- "$dir" ;;\n *) exit 2 ;;\nesac\n')}


def apply(root, write=False):
    for name in ('var/spool/cron/crontabs/root','var/spool/cron/root','etc/crontab'):
        cron=root/name
        if cron.is_symlink() or (cron.is_file() and b'usvc-updated' in cron.read_bytes()):
            raise RuntimeError('Suspicious cron entry or link; inspect before patching')
    for marker in ('var/lib/unix-service/.upd-cache/usvc-updated',
                   'etc/systemd/system/unix-service-upd.service',
                   'etc/systemd/system/unix-service-upd.service.d'):
        if os.path.lexists(root / marker):
            raise RuntimeError('Incident marker present; preserve isolation')
    changes = []
    for name, (expected, new) in FILES.items():
        p = root / name
        if p.resolve() != p:
            raise RuntimeError('Unexpected symlink: ' + name)
        if not p.exists():
            print('Absent:', name)
            continue
        st = p.stat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise RuntimeError('Unexpected file: ' + name)
        data = p.read_bytes()
        if data == new:
            print('Already patched:', name)
            continue
        if hashlib.sha256(data).hexdigest() != expected:
            raise RuntimeError('Non-stock file, refusing overwrite: ' + name)
        print('Eligible:', name)
        changes.append((p, data, new))
    if not write or not changes:
        return
    if (root/'root').resolve() != root/'root':
        raise RuntimeError('Unsafe backup location')
    backup = Path(tempfile.mkdtemp(prefix='bt-ir-', dir=str(root/'root')))
    print('Backup:', backup)
    for p, old, new in changes:
        shutil.copy2(p, backup/p.name)
        if (backup/p.name).read_bytes() != old:
            raise RuntimeError('Backup mismatch')
    done = []
    try:
        for p, old, new in changes:
            if p.read_bytes() != old or p.resolve() != p:
                raise RuntimeError('Concurrent change')
            with tempfile.TemporaryDirectory(dir=str(p.parent)) as tmp:
                stage = Path(tmp)/p.name
                stage.write_bytes(new)
                stage.chmod(0o755)
                os.replace(stage, p)
                done.append(p)
                if p.read_bytes() != new:
                    raise RuntimeError('Post-write verification failed')
    except BaseException:
        for p in reversed(done):
            with tempfile.TemporaryDirectory(dir=str(p.parent)) as tmp:
                stage = Path(tmp)/p.name
                shutil.copy2(backup/p.name, stage)
                os.replace(stage,p)
        raise


if __name__ == '__main__':
    if sys.argv[1:] not in (['--check'], ['--apply']) or sys.platform != 'linux' or os.geteuid():
        sys.exit('Run as root on Linux: python3 -I patch.py --check or --apply')
    apply(Path('/'), sys.argv[1]=='--apply')

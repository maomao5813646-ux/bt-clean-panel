# Existing-host update and WebSSH hardening

Standalone patch for trusted Linux installations matching the default v20261213-html-miss-guard files. Not a full installer or malware removal tool. Not for suspect or quarantined hosts. Requires system Python 3.8+.

Verify patch.py against an independently trusted SHA256 before use:

    ea81c80108ed8125320fdcd0d5dc3e523bc8f671332280fcab80e98db7960721

From a root-owned directory run sudo /usr/bin/python3 -I patch.py --check.
Review eligible files, take a snapshot and ensure no update job is running.
Use sudo /usr/bin/python3 -I patch.py --apply only after review.
Absent files are skipped. Unknown versions or incident indicators abort the patch.
Backup: /root/bt-ir-* on each change. Do not execute archived updaters.

Changes only the stock bt-clean-update and WebSSH installer. The updater now
requires a trusted local Python patch and its independently verified digest;
no unattended remote update. WebSSH uses existing local assets. No service
restart, SSH configuration, firewall or crontab changes. Other plugin download
paths and previous installation packages remain outside scope.

Regression test in a scratch directory:
python3 -I maintenance/ir_test.py /path/to/original/bt-clean-20260617.tar.gz maintenance


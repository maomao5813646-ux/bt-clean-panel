#!/usr/bin/env python3
"""Explicitly opt a trusted-proxy ingress and selected hosts into miss shedding."""
import argparse
import datetime
import ipaddress
from pathlib import Path
import re
import shutil
import subprocess


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--ingress-config', type=Path, required=True)
    parser.add_argument('--host', action='append', required=True)
    args = parser.parse_args()
    for host in args.host:
        if not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?', host):
            raise ValueError('Invalid hostname')
    ingress = args.ingress_config.resolve(strict=True)
    if ingress.parent != Path('/www/server/panel/vhost/nginx'):
        raise ValueError('Expected a panel-managed ingress config')
    original = ingress.read_text()
    peers = re.findall(r'^\s*allow\s+([^;]+);', original, re.M)
    if not peers or not re.search(r'^\s*deny all;', original, re.M):
        raise ValueError('Ingress must have an explicit trusted peer allowlist')
    peers = [str(ipaddress.ip_network(p.strip(), strict=False)) for p in peers]
    marker = '    location / {\n        access_by_lua_block { }'
    installed = '    location / {\n        access_by_lua_file /www/server/nginx/conf/local_waf/bt_origin_miss_guard.lua;\n        log_by_lua_file /www/server/nginx/conf/local_waf/bt_origin_miss_guard.lua;'
    if original.count(installed) == 1:
        marker = installed
    if original.count(marker) != 1:
        raise ValueError('Unsupported ingress layout; nothing changed')
    lua = Path('/www/server/nginx/conf/local_waf/bt_origin_miss_guard.lua')
    conf = ingress.parent / '0.bt_origin_miss_guard.conf'
    feed = Path('/www/server/panel/data/bt_search_spider/verified_spider_geo.conf').read_text()
    crawlers = set()
    for name in ('google', 'bing'):
        match = re.search(r'geo \$bt_clean_' + name + r'_crawler_ip\s*\{([^}]+)\}', feed)
        if not match:
            raise ValueError('Verified crawler ranges unavailable')
        for network in re.findall(r'^\s*([0-9a-fA-F:./]+)\s+1;', match.group(1), re.M):
            crawlers.add(str(ipaddress.ip_network(network)))
    if not crawlers:
        raise ValueError('Crawler allowlist empty')
    config = 'lua_shared_dict bt_origin_misses 16m;\n'
    config += 'map $host $bt_miss_host { default 0; ' + ' '.join(h+' 1;' for h in args.host) + ' }\n'
    config += 'geo $realip_remote_addr $bt_miss_peer { default 0;\n' + ''.join(p+' 1;\n' for p in peers) + '}\n'
    config += 'geo $http_x_real_ip $bt_miss_crawler { default 0;\n' + ''.join(p+' 1;\n' for p in sorted(crawlers)) + '}\n'
    replacement = '    location / {\n        access_by_lua_file ' + str(lua) + ';\n        log_by_lua_file ' + str(lua) + ';'
    backup = Path('/root/origin-miss-enable-' + datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
    backup.mkdir(mode=0o700)
    contents = {ingress: original.encode(), conf: conf.read_bytes() if conf.exists() else None, lua: lua.read_bytes() if lua.exists() else None}
    for path, content in contents.items():
        if content is not None:
            shutil.copy2(path, backup / path.name)
    nginx = ['/www/server/nginx/sbin/nginx.real_btclean', '-p', '/www/server/nginx/', '-c', '/www/server/nginx/conf/nginx.conf']
    subprocess.run(nginx+['-t'], check=True, capture_output=True)
    try:
        lua.write_bytes(Path(__file__).with_name('bt_origin_miss_guard.lua').read_bytes())
        conf.write_text(config)
        lua.chmod(0o644)
        conf.chmod(0o644)
        ingress.write_text(original.replace(marker, replacement))
        subprocess.run(nginx+['-t'], check=True, capture_output=True)
        subprocess.run(nginx+['-s','reload'], check=True, capture_output=True)
    except Exception:
        for path, content in contents.items():
            if content is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(content)
        subprocess.run(nginx+['-t'], check=True, capture_output=True)
        subprocess.run(nginx+['-s','reload'], check=True, capture_output=True)
        raise
    print('BACKUP=' + str(backup))
    print('PASS: miss guard enabled for ' + ','.join(args.host) + '; peers=' + str(len(peers)) + '; crawler_ranges=' + str(len(crawlers)))


if __name__ == '__main__':
    main()

# Trusted origin miss guard

This optional rule sheds repeated probes before the Go origin without changing
the application or applying a small shared limit to every visitor behind a proxy.
It is intentionally opt-in per hostname and dedicated ingress configuration.

Only GET/HEAD requests with selected resource extensions are eligible. A real
source IP is required in X-Real-IP, and only peers already in the ingress allowlist
are trusted. The existing allow/deny ACL remains unchanged. Never expose this
ingress to arbitrary clients that can forge X-Real-IP.

The key is source IP plus hostname. Count upstream 404 paths and also upstream
200 responses for .csv, .bin and .parquet paths when the type is text/html
and Content-Disposition is absent or empty. This is a rate signal, not a
permanent file block or a rewrite of the response. Twenty distinct paths within
30 seconds suppress eligible requests for 30 seconds. An upstream 429 suppresses
eligible requests for five seconds. Suppressed requests return 429/no-store,
Retry-After 30 and X-BT-Origin-Guard: miss-budget without reaching the origin.
The client-facing retry advice is deliberately conservative for both cases.
Ordinary WAF rules elsewhere remain unchanged.

Homepage/article routes, assets/static/uploads, administrative and API paths,
Authorization headers, session/auth/token cookies and verified Google/Bing
source ranges bypass this additional guard. A User-Agent string alone does not
grant a bypass. Tracking cookies do not prove authentication. Crawler ranges
are taken from the local official-feed snapshot; rerun the installer to refresh
the snapshot after the feed updater runs. Missing IP, exhausted shared memory
and unavailable counters fail open rather than generating server errors.

Install after reviewing the ingress and choosing an affected hostname:

```sh
python3 /www/server/panel/script/bt_install_origin_miss_guard.py \
  --ingress-config /www/server/panel/vhost/nginx/YOUR_INGRESS.conf \
  --host YOUR_HOSTNAME
```

The installer supports a dedicated allowlisted server with an explicit empty
access_by_lua_block in location /. Unsupported layouts fail before changes.
Existing deployments may be updated by rerunning with the full desired host list.
It backs up affected files, tests Nginx and smoothly reloads, restoring files on
failure. It does not restart Go, change SSH settings or rewrite other vhosts.
Before restoring backups, account for later edits by other administrators.

```sh
luajit maintenance/test_origin_miss_guard.lua panel/script/bt_origin_miss_guard.lua
```

Tests cover source/host separation, ordinary paths, cookies, authorization,
verified crawlers, repeated versus distinct missing paths, IPv6 and allocation
failure. This is not a general DDoS solution: sufficiently distributed or
authenticated-looking traffic can evade it. Monitor upstream counts and CPU;
do not infer traffic reduction solely from an increased 429 count.

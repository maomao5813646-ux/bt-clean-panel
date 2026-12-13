-- Opt-in guard for trusted proxy ingress. Never group visitors by proxy IP.
if ngx.is_subrequest then return end
local phase = ngx.get_phase()
local dict = ngx.shared.bt_origin_misses
if not dict then return end

if phase == "log" then
    local key = ngx.ctx.bt_miss_key
    if not key then return end
    local status = tostring(ngx.var.upstream_status or ""):match("(%d%d%d)%s*$")
    if status == "429" then
        dict:set("block:" .. key, true, 5)
    elseif status == "404" or (status == "200" and
        (ngx.var.upstream_http_content_type or ""):lower():match("^text/html%f[%W]") and
        (ngx.var.upstream_http_content_disposition or "") == "" and
        ({csv=true,bin=true,parquet=true})[ngx.var.uri:lower():match("%.([a-z0-9]+)$")]) then
        local seen = "seen:" .. key .. ":" .. ngx.md5(ngx.var.uri)
        if dict:add(seen, true, 30) then
            local count = dict:incr("count:" .. key, 1, 0, 30)
            if type(count) == "number" and count >= 20 then
                dict:set("block:" .. key, true, 30)
            end
        end
    end
    return
end

if phase ~= "access" or ngx.var.bt_miss_host ~= "1" or
   ngx.var.bt_miss_peer ~= "1" or ngx.var.bt_miss_crawler == "1" then return end
if ngx.var.request_method ~= "GET" and ngx.var.request_method ~= "HEAD" then return end
if (ngx.var.http_authorization or "") ~= "" then return end
-- Tracking cookies do not prove a session; preserve session/auth cookie flows.
for cookie in (ngx.var.http_cookie or ""):gmatch("[^;]+") do
    local name = (cookie:match("^%s*([^=%s]+)%s*=") or ""):lower()
    if name:find("session", 1, true) or name:find("auth", 1, true) or
       name:find("token", 1, true) or name == "sid" then return end
end
local uri = (ngx.var.uri or ""):lower()
for _, prefix in ipairs({"/go", "/kuaipai", "/healthz", "/login", "/api/", "/__", "/.well-known/",
                         "/assets/", "/static/", "/uploads/", "/sitemap", "/robots.txt", "/manifest"}) do
    if uri:sub(1, #prefix) == prefix then return end
end
local extensions = {
    json=true, jsonl=true, json5=true, geojson=true, topojson=true, map=true,
    txt=true, text=true, xml=true, xsl=true, xslt=true, yaml=true, yml=true,
    ini=true, toml=true, csv=true, tsv=true, gql=true, graphql=true, dat=true,
    msgpack=true, orc=true, parquet=true, wasm=true, webmanifest=true,
    manifest=true, rss=true, atom=true, ics=true, xz=true, bz2=true, zst=true, br=true,
    zip=true, gz=true, tar=true, tgz=true, rar=true, ["7z"]=true, bin=true,
    sqlite=true, db=true, sql=true, conf=true, cfg=true, log=true, bak=true
}
if not extensions[uri:match("%.([a-z0-9]+)$")] then return end
local source = ngx.var.http_x_real_ip or ""
if #source == 0 or #source > 45 then return end
local ffi = require("ffi")
pcall(ffi.cdef, "int inet_pton(int af, const char *src, void *dst);")
local buffer = ffi.new("unsigned char[16]")
if ffi.C.inet_pton(2, source, buffer) ~= 1 and ffi.C.inet_pton(10, source, buffer) ~= 1 then return end
local key = ngx.md5(source .. "|" .. ngx.var.host)
ngx.ctx.bt_miss_key = key
if dict:get("block:" .. key) then
    ngx.ctx.bt_miss_key = nil
    ngx.header["Retry-After"] = "30"
    ngx.header["Cache-Control"] = "no-store"
    ngx.header["X-BT-Origin-Guard"] = "miss-budget"
    return ngx.exit(429)
end

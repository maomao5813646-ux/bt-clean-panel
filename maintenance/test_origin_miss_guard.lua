local file = assert(arg[1])
local storage, fail_incr = {}, false
local dict = {
 get=function(_, k) return storage[k] end,
 set=function(_, k, v) storage[k]=v return true end,
 add=function(_, k, v) if storage[k] then return false end storage[k]=v return true end,
 incr=function(_, k, n) if fail_incr then return nil end storage[k]=(storage[k] or 0)+n return storage[k] end
}
local phase = "access"
local function request(source, uri, status, overrides)
 _G.ngx={shared={bt_origin_misses=dict},ctx={},header={},is_subrequest=false,
  get_phase=function() return phase end, md5=function(v) return v end,
  exit=function(v) return v end,
  var={bt_miss_host="1",bt_miss_peer="1",bt_miss_crawler="0",request_method="GET",
       host="example.test",uri=uri,http_x_real_ip=source,upstream_status=status}}
 for k,v in pairs(overrides or {}) do ngx.var[k]=v end
 phase="access"
 local result=assert(loadfile(file))()
 if not result then phase="log"; assert(loadfile(file))() end
 return result
end
for i=1,20 do assert(request('192.0.2.1','/random'..i..'.json','404')==nil) end
assert(request('192.0.2.1','/next.json','404')==429)
assert(request('192.0.2.2','/next.json','200')==nil)
for _,path in ipairs({'/','/article.html','/assets/test.json','/uploads/test.map','/api/test.json','/robots.txt','/sitemap.xml','/go-admin'}) do
 assert(request('192.0.2.1',path,'200')==nil)
end
assert(request('192.0.2.1','/test.json','200',{http_cookie='tracking=x'})==429)
for _,overrides in ipairs({{http_cookie='session=x'},{http_cookie='sid=x'},{http_cookie='auth_token=x'},{http_authorization='Bearer x'},
 {bt_miss_crawler='1'},{bt_miss_peer='0'},{bt_miss_host='0'},{request_method='POST'},{host='other.test'}}) do
 assert(request('192.0.2.1','/test.json','200',overrides)==nil)
end
for i=1,25 do assert(request('192.0.2.3','/same.json','404')==nil) end
assert(request('2001:db8::1','/test.json','429')==nil)
assert(request('2001:db8::1','/next.json','200')==429)
assert(request('not-an-ip','/test.json','429')==nil)
local html = {upstream_http_content_type='text/html; charset=utf-8'}
for i=1,25 do
 assert(not request('192.0.2.6','/d'..i..'.csv','200',{upstream_http_content_type='text/csv'}))
 assert(not request('192.0.2.7','/d'..i..'.bin','200',{upstream_http_content_type='text/html',upstream_http_content_disposition='attachment'}))
 assert(not request('192.0.2.9','/d'..i..'.json','200',html))
end
for i=1,20 do
 local ext = ({'.CSV','.bin','.parquet'})[1+i%3]
 assert(not request('192.0.2.8','/d'..i..ext,'200',html))
end
assert(request('192.0.2.8','/next.bin','200')==429)
fail_incr=true
assert(request('192.0.2.4','/x.json','404')==nil)
print('PASS: distinct misses, upstream 429, visitor/host isolation, crawler and private bypass, IPv6, invalid IP, allocation failure')

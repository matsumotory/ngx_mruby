# Nginx::Upstream for the upstream that nginx makes for an address in
# proxy_pass, without an upstream {} block: #server works, and
# #keepalive_cache and #keepalive_cache= raise RuntimeError.
# Config: test/conf/conf.d/126-upstream-without-block.conf (port 18349).

t = SimpleTest.new "ngx_mruby test: Nginx::Upstream without an upstream block"

def upstream_without_block_get(path)
  HttpRequest.new.get(base(18349) + path)
end

t.assert('upstream without block', 'Nginx::Upstream#server returns the address in proxy_pass') do
  res = upstream_without_block_get('/server')
  t.assert_equal 200, res.code
  t.assert_equal '192.0.2.41:18350', res['body']
end

['/keepalive_cache', '/keepalive_cache_set'].each do |path|
  t.assert('upstream without block', "#{path} raises RuntimeError, and the worker answers the next request") do
    res = upstream_without_block_get(path)
    t.assert_equal 200, res.code
    t.assert_equal 'RuntimeError: the upstream has no upstream {} block', res['body']
    t.assert_equal 200, upstream_without_block_get('/server').code
  end
end

t.report

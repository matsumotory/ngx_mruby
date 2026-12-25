# mruby_upstream_keepalive and proxy_limit_rate: a connection that served a
# response at a limited rate serves the next request at once.
# The nginx, the upstream and the two requests are those of
# test/t/cases/_upstream_keepalive_rate.rb (ports 18370 and 18371).

t = SimpleTest.new "ngx_mruby test: mruby_upstream_keepalive after a response with proxy_limit_rate"

r = {}
`ruby #{suite_path("test/t/cases/_upstream_keepalive_rate.rb")}`.split("\n").each do |line|
  key, value = line.split('=', 2)
  r[key] = value
end
puts r.inspect if r['error'] || r['sanitizer']

t.assert('upstream keepalive rate', 'the response of the location with proxy_limit_rate') do
  t.assert_equal '200 1 900', r['first']
end

t.assert('upstream keepalive rate', 'the next response comes on the same connection of the upstream') do
  t.assert_equal '200 1 900', r['second']
end

t.assert('upstream keepalive rate', 'nginx stays until it is stopped') do
  t.assert_equal nil, r['error']
  t.assert_equal nil, r['sanitizer']
  t.assert_equal 'exited 0', r['exit']
end

t.report

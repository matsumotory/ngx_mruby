# mruby_upstream_keepalive must not keep an upstream connection for reuse when
# the response arrived before nginx finished sending the request body to the
# upstream. nginx's own keepalive does not keep such a connection, so a later
# request gets a connection of its own. The mock upstream, the nginx and the
# two requests are in test/t/cases/_upstream_earlyresp.rb (ports 18205 and
# 18206). This runs on every version of nginx, since mruby_upstream_keepalive
# and proxy_request_buffering are not version specific.

t = SimpleTest.new "ngx_mruby test: mruby_upstream_keepalive and an early response"

# The "key=value" lines of the helper, as a Hash.
r = {}
`ruby #{suite_path('test/t/cases/_upstream_earlyresp.rb')}`.split("\n").each do |line|
  key, value = line.split('=', 2)
  r[key] = value
end

if r['error'] || r['workers'] != '' || r['exit'] != 'exited 0' || r['sanitizer']
  puts r.inspect
  log = File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'upstream_earlyresp.error.log')
  puts File.read(log) if File.exist?(log)
end

t.assert('upstream keepalive early response', 'the first request gets its early response') do
  t.assert_equal '200', r['a_status']
end

t.assert('upstream keepalive early response', 'the second request gets a response') do
  t.assert_equal '200', r['b_status']
end

t.assert('upstream keepalive early response',
         'the second request uses a new upstream connection, not the one whose request body was not fully sent') do
  t.assert_equal 'no', r['reuse']
  t.assert_equal '2', r['upstream_conns']
end

t.assert('upstream keepalive early response', 'the worker stays until nginx is stopped') do
  t.assert_equal nil, r['error']
  t.assert_equal '', r['workers']
  t.assert_equal 'exited 0', r['exit']
  t.assert_equal nil, r['sanitizer']
end

t.report

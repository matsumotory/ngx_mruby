# mruby_upstream_keepalive keeps the connections of each location for its own
# requests, as nginx 1.29.7 and later do when a block has no keepalive: a
# location does not get a connection that another one opened with other TLS
# settings. The parameter shared lets every location use every connection, as
# "keepalive N" does.
# The nginx is that of test/t/cases/_upstream_keepalive_location.rb (ports 18370
# and 18371). nginx_t is in test/t/cases/_prelude.rb.

t = SimpleTest.new "ngx_mruby test: mruby_upstream_keepalive and the locations"

def upstream_keepalive_location(name, directive)
  result = {}
  `ruby #{suite_path('test/t/cases/_upstream_keepalive_location.rb')} #{name} '#{directive}'`.split("\n").each do |line|
    key, value = line.split('=', 2)
    result[key] = value
  end
  puts result.inspect if result['error'] || result['sanitizer']
  result
end

{
  'mruby_upstream_keepalive 4;' => ['upstream_keepalive_location', '200 SUCCESS 1|200 NONE 1|502|200 SUCCESS 2|200 NONE 2'],
  'mruby_upstream_keepalive 4 shared;' => ['upstream_keepalive_shared', '200 SUCCESS 1|200 SUCCESS 2|200 SUCCESS 3|200 SUCCESS 4|200 SUCCESS 5'],
}.each do |directive, (name, expected)|
  r = upstream_keepalive_location(name, directive)
  t.assert("upstream keepalive location - #{directive}", 'a location with a client certificate, one without, one that verifies the server') do
    t.assert_equal expected, r['requests']
  end
  t.assert("upstream keepalive location - #{directive}", 'nginx stays until it is stopped') do
    t.assert_equal nil, r['error']
    t.assert_equal nil, r['sanitizer']
    t.assert_equal 'exited 0', r['exit']
  end
end

t.assert('upstream keepalive location', 'another parameter stops the configuration') do
  out = nginx_t('http { upstream u { server 127.0.0.1:18371; mruby_upstream_keepalive 4 other; } }')
  t.assert_true out.include?('invalid parameter "other"'), out
end

t.report

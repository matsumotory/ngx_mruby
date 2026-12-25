# Nginx::Upstream#server and Nginx::Stream::Connection#upstream_server of an
# upstream with a zone and a server with the parameter resolve (nginx 1.27.3
# and later). nginx removes the server when its name no longer resolves to
# the address, and adds one for a new address. An object that a handler keeps
# while it waits gives the server that the upstream has when the method is
# called, and nil when it has none.
# The nginx and the DNS server are those of test/t/cases/_upstream_resolve.rb
# (ports 18372 to 18375). nginx_t is in test/t/cases/_prelude.rb.

t = SimpleTest.new "ngx_mruby test: the server of an upstream whose name is resolved again"

def upstream_resolve
  result = {}
  `ruby #{suite_path('test/t/cases/_upstream_resolve.rb')}`.split("\n").each do |line|
    key, value = line.split('=', 2)
    result[key] = value
  end
  result
end

out = nginx_t('http { resolver 127.0.0.1:18372; upstream u { zone u 64k; server up.example.test:18375 resolve; } }')
if out.include?('invalid parameter "resolve"')
  puts 'upstream_resolve: skipped: this nginx has no parameter resolve'
else
  r = upstream_resolve
  puts r.inspect if r['error'] || r['sanitizer']

  servers = '["127.0.0.1:18375", nil, "127.0.0.2:18375"]'
  t.assert('upstream resolve', 'Nginx::Upstream#server gives the server that the upstream has now') do
    t.assert_equal servers, r['http']
  end

  t.assert('upstream resolve', 'Nginx::Stream::Connection#upstream_server gives the server that the upstream has now') do
    t.assert_equal servers, r['stream']
  end

  t.assert('upstream resolve', 'nginx stays until it is stopped') do
    t.assert_equal nil, r['error']
    t.assert_equal nil, r['sanitizer']
    t.assert_equal 'exited 0', r['exit']
  end
end

t.report

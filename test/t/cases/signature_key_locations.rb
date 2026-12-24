# The locations through which the samples ask another server for its public
# keys, in servers that the samples do not have (test/t/cases/_key_locations.rb,
# ports 18358 and 18359): the samples of docs/guides/verify-tokens.md
# (116-guide-remote-keys.conf), docs/guides/signed-agents.md
# (120-guide-signed-agents.conf) and docs/guides/mcp-tool-authorization.md
# (111-mcp-tool-authorization.conf). And the location through which the sample
# of docs/guides/http-api.md (113-guide-http-api.conf) asks a service.

t = SimpleTest.new "ngx_mruby test: the locations of the samples that fetch public keys"

locations = {}
`ruby #{suite_path('test/t/cases/_key_locations.rb')}`.split("\n").each do |line|
  key, value = line.split('=', 2)
  locations[key] = value
end
puts locations.inspect if locations['error'] || locations['sanitizer']
samples = %w[tokens agents mcp]

samples.each do |sample|
  t.assert('key locations: issuers', "#{sample}: two issuers on one host, in two servers, each have their own keys") do
    t.assert_equal 'user of a, user of b, unknown_key', locations["#{sample}.issuers"]
  end
end

samples.each do |sample|
  t.assert('key locations: issuers', "#{sample}: two issuers behind one upstream each have their own keys") do
    t.assert_equal 'user of a, user of b, unknown_key', locations["#{sample}.upstream"]
  end
end

samples.each do |sample|
  t.assert('key locations: Host', "#{sample}: the issuer gets its own name in Host, and not the one of the client's request") do
    t.assert_equal 'unknown_key, user of a', locations["#{sample}.host"]
    t.assert_equal '127.0.0.1:18359 -', locations["#{sample}.host_asked"]
  end
end

samples.each do |sample|
  t.assert('key locations: X-Accel-Redirect', "#{sample}: a response with X-Accel-Redirect is the set, and starts no request in the server") do
    t.assert_equal '403, user of a', locations["#{sample}.redirect"]
    t.assert_equal '0', locations["#{sample}.denied"]
  end
end

t.assert('key locations: X-Accel-Redirect', 'http_api: a response with X-Accel-Redirect is that of the service, and starts no request in the server') do
  t.assert_equal '403, 200 from the service', locations['http_api.redirect']
  t.assert_equal '0', locations['http_api.denied']
end

t.assert('key locations', 'nginx stays until it is stopped') do
  t.assert_nil locations['error']
  t.assert_nil locations['sanitizer']
  t.assert_equal 'exited 0', locations['exit']
end

t.report

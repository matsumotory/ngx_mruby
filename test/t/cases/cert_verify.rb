# The mruby https client (SimpleHttp and HttpRequest on PolarSSL::SSL) verifies
# the server certificate by default: it checks the chain against the trusted
# CAs and that the certificate matches the host name. The client runs in the
# test nginx (test/conf/conf.d/cert_verify.conf, port 18244);
# test/t/cases/_cert_verify.rb starts the TLS origins and drives it, and prints
# a "key=value" line for each location. The certificates come from test.sh.
t = SimpleTest.new "ngx_mruby test: the https client verifies the server certificate"

out = {}
`ruby test/t/cases/_cert_verify.rb`.split("\n").each do |line|
  key, value = line.split('=', 2)
  out[key] = value
end
puts out.inspect if out['error']

t.assert('cert_verify', 'a trusted certificate whose name matches 127.0.0.1 is accepted') do
  t.assert_equal 'code=200', out['good']
end

t.assert('cert_verify', 'a self-signed certificate the client does not trust is rejected, saying so') do
  v = out['selfsigned_verify'].to_s
  t.assert_true v.start_with?('raise=') && v.downcase.include?('self') && v.downcase.include?('signed')
end

t.assert('cert_verify', 'the certificate check can be turned off for one request') do
  t.assert_equal 'code=200', out['selfsigned_noverify']
end

t.assert('cert_verify', 'a trusted certificate whose name does not match the host is rejected, saying so') do
  v = out['badname'].to_s
  t.assert_true v.start_with?('raise=') && v.downcase.include?('mismatch')
end

t.report

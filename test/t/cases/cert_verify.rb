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

t.assert('cert_verify', 'a large request body round-trips over TLS') do
  t.assert_equal 'code=200', out['bigpost']
end

t.assert('cert_verify', 'a ca_file that cannot be read raises, naming the file') do
  v = out['badcafile'].to_s
  t.assert_true v.start_with?('raise=') && v.include?('the CA file cannot be read') && v.include?('does-not-exist.crt')
end

t.assert('cert_verify', 'a complete response from a server with no close_notify is returned') do
  t.assert_equal 'code=200', out['noshutdown']
end

t.assert('cert_verify', 'a response shorter than its Content-Length, with no close_notify, is rejected') do
  v = out['truncated'].to_s
  t.assert_true v.start_with?('raise=') && v.include?('shorter than') && v.include?('Content-Length')
end

t.assert('cert_verify', 'a handshake that failed to set up raises again, and checks a host name set afterwards') do
  parts = out['retry'].to_s.split('|')
  t.assert_equal 8, parts.size
  t.assert_true parts[0].start_with?('raise:') && parts[0].include?('IP address')
  t.assert_equal parts[0], parts[1]
  t.assert_true parts[2].start_with?('raise:') && parts[2].downcase.include?('mismatch')
  t.assert_equal ['raise:unreadable'] * 5, parts[3, 5]
end

t.assert('cert_verify', 'the settings of a connection cannot change after its handshake') do
  t.assert_equal 'handshake:true|authmode:raise|hostname:raise|ca_file:raise|ca_path:raise|socket:raise',
                 out['after_handshake']
end

t.assert('cert_verify', 'ca_path takes a list of directories separated by a colon') do
  t.assert_equal 'code=200', out['capath']
end

t.assert('cert_verify', 'a ca_path entry that does not exist raises, naming it') do
  v = out['capath_missing'].to_s
  t.assert_true v.start_with?('raise=') && v.include?('the CA directory cannot be read') && v.end_with?('/no-such-dir')
end

t.assert('cert_verify', 'a ca_path entry that is not a directory raises, naming it') do
  v = out['capath_notdir'].to_s
  t.assert_true v.start_with?('raise=') && v.include?('the CA directory cannot be read') && v.end_with?('/certverify-good.crt')
end

t.assert('cert_verify', 'a request whose handshake raises closes its socket') do
  v = out['fd_after_fail'].to_s
  t.assert_true v == 'fds=0' || (v == 'skip' && !File.exist?('/proc/self/fd'))
end

t.assert('cert_verify', 'SSL#bytes_available gives the queued socket bytes before a read, the rest of the record after one byte, and 0 once read and after close') do
  t.assert_equal 'queued:true|after_one:true|page:true|drained:0|closed:0', out['bytes_available']
end

t.report

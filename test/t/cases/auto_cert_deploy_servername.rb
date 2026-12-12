# Nginx::SSL::ACME::Dehydrated#auto_cert_deploy runs the dehydrated command only
# for a DNS host name, and passes the name through unchanged. For any other
# servername it raises and does not run the command.
#
# Config: test/conf/conf.d/79-auto-cert-deploy-servername.conf runs a TLS server
# on 18236 whose handshake handler calls auto_cert_deploy with the servername,
# using test/html/auto_cert_deploy_bin.sh in place of the dehydrated binary. The
# stand-in creates auto_cert_deploy_ran when it runs and writes the --domain
# value to auto_cert_deploy_domain. When auto_cert_deploy raises, the handler
# writes the servername to auto_cert_deploy_refused. We connect with openssl
# s_client and set the servername.
#
# In a build without the auto-ssl mrbgem (the default build has it) the case
# prints why it skips and checks nothing, as test/t/cases/auto_ssl.rb does.

t = SimpleTest.new "ngx_mruby test: auto_cert_deploy runs dehydrated only for a valid host name"

ACD_PORT = 18236
ACD_HTML = File.join(ENV['NGINX_INSTALL_DIR'], 'html')
ACD_RAN = File.join(ACD_HTML, 'auto_cert_deploy_ran')
ACD_DOMAIN = File.join(ACD_HTML, 'auto_cert_deploy_domain')
ACD_REFUSED = File.join(ACD_HTML, 'auto_cert_deploy_refused')

def acd_reset
  `rm -f '#{ACD_RAN}' '#{ACD_DOMAIN}' '#{ACD_REFUSED}'`
end

# openssl s_client blocks until the TLS handshake finishes or fails, by which
# time nginx has run the handshake handler, so no extra wait is needed. With
# servername=nil, no SNI is sent.
def acd_connect(servername)
  name = servername ? "-servername '#{servername}'" : ""
  `openssl s_client -connect 127.0.0.1:#{ACD_PORT} #{name} </dev/null >/dev/null 2>&1`
end

# The content of one of the files above, or nil when it does not exist.
def acd_read(file)
  File.exist?(file) ? File.read(file) : nil
end

acd_built = HttpRequest.new.get(base(18171) + '/auto-ssl/built')['body']
if acd_built == 'false'
  puts "auto_cert_deploy_servername: skipped: the build has no auto-ssl mrbgem"
else
  # A host name runs the command, and the name reaches dehydrated unchanged.
  ["example.test", "Host-1.Example.test", "host.example.test."].each do |name|
    t.assert("auto_cert_deploy runs the command for a host name (#{name})", "openssl s_client to 127.0.0.1:#{ACD_PORT}") do
      acd_reset
      acd_connect(name)
      t.assert_true File.exist?(ACD_RAN), "the command did not run for #{name}"
      t.assert_equal name, acd_read(ACD_DOMAIN), "the servername did not reach dehydrated unchanged"
    end
  end

  # For a servername that is not a host name, auto_cert_deploy raises and does
  # not run the command.
  {
    "an underscore" => "a_b.test",
    "a wildcard" => "*.example.test",
    "a leading hyphen" => "-bad.test",
    "a trailing hyphen" => "bad-.test",
    "an empty label" => "a..b.test",
    "a label over 63 bytes" => "#{'a' * 64}.test",
  }.each do |what, name|
    t.assert("auto_cert_deploy raises for a servername with #{what}", "openssl s_client to 127.0.0.1:#{ACD_PORT}") do
      acd_reset
      acd_connect(name)
      t.assert_equal name, acd_read(ACD_REFUSED), "auto_cert_deploy did not raise for the servername"
      t.assert_false File.exist?(ACD_RAN), "the command ran for a servername that is not a host name"
    end
  end

  t.assert("auto_cert_deploy raises for a connection without a servername", "openssl s_client without -servername") do
    acd_reset
    acd_connect(nil)
    t.assert_equal "", acd_read(ACD_REFUSED), "auto_cert_deploy did not raise without a servername"
    t.assert_false File.exist?(ACD_RAN), "the command ran without a servername"
  end
  acd_reset
end

t.report

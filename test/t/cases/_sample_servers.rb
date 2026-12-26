#!/usr/bin/env ruby
# The server of a sample that verifies tokens or signed requests, twice in one
# http block: as the file of the sample has it, and as a copy of its text in
# which only the name of the server is another one, wherever the text has it. An
# nginx of its own (test/t/cases/_private_nginx.rb) serves both with the script
# of the sample. It runs with CRuby, like the other helpers in this directory,
# for test/t/cases/signature_sample_servers.rb.
#
# Usage: ruby test/t/cases/_sample_servers.rb SAMPLE
#
# SAMPLE is one of SAMPLES. Port 18358 is the server of the sample and 18359 the
# copy. A socket in the directory of this nginx answers the public keys that the
# location of a sample fetches.
#
# The script prints these lines, and those that private_nginx describes:
#
#   answers  what four requests got: to the server of the sample, one that is
#            made for it and one that is made for the copy; and to the copy, one
#            that is made for it and one that is made for the server of the
#            sample. The body, or the status when it is not 200
#   same     what nginx -t says when the copy has the name of the sample: the
#            reason why nginx does not start, or "nginx starts"

require 'json'
require_relative '_private_nginx'
require_relative '_signature_tokens'
require_relative '_http_signatures'

# The file of the sample, and the name of its server.
SAMPLES = {
  'tokens' => ['113-guide-verify-tokens.conf', 'api.example.com'],
  'remote_tokens' => ['116-guide-remote-keys.conf', 'api.example.com'],
  'agents' => ['120-guide-signed-agents.conf', 'www.example.com'],
}.freeze
COPY = 'copy.example.com'
AGENT = 'https://agent.example/.well-known/http-message-signatures-directory'

sample = ARGV[0]
file, name = SAMPLES.fetch(sample)
html = File.join(ENV.fetch('NGINX_INSTALL_DIR'), 'html')
# The issuer of the tokens has the key pair that test.sh made for its guide.
key = if sample == 'agents'
        SignatureTokens::Key.new('Ed25519')
      else
        SignatureTokens::Key.new('P-256', 'key-1', File.join(html, 'guide_verify_tokens.key'))
      end

# The file as test.sh installed it. This nginx has another working directory, so
# the paths of the scripts are absolute here.
text = File.read(File.join(ENV.fetch('NGINX_INSTALL_DIR'), 'conf', 'conf.d', file)).gsub(%r{(?<= )build(_dynamic)?/nginx/html}, html)
http, server = text.match(/\A(.*?)(^server \{$.*^\}$)/m).captures
url = server[/^ *proxy_pass (\S+);/, 1]
server = server.gsub(url, 'http://unix:keys.sock:/keys') if url

at = ->(port, server_text) { server_text.sub(/listen 127\.0\.0\.1:\d+( ssl)?;/, "listen 127.0.0.1:#{port};") }
blocks = lambda do |copy_name|
  <<~CONF
    http {
    #{http}
    #{at.call(18358, server)}
    #{at.call(18359, server.gsub(name, copy_name))}
    server {
        listen unix:keys.sock;
        return 200 '#{JSON.generate('keys' => [key.jwk])}';
    }
    }
  CONF
end

# The path and the fields of a request that is made for the server with the name.
request = lambda do |server_name|
  now = Time.now.to_i
  if sample == 'agents'
    components = [['"@authority"', server_name], ['"signature-agent";key="sig1"', "\"#{AGENT}\""]]
    members = { 'created' => now, 'expires' => now + 300, 'keyid' => key.thumbprint, 'tag' => 'web-bot-auth' }
    fields = HttpSignatures.sign(key, 'ed25519', components, members).merge('Signature-Agent' => "sig1=\"#{AGENT}\"")
    ['/search', { 'Host' => server_name }.merge(fields)]
  else
    claims = { 'iss' => 'https://auth.example.com', 'aud' => "https://#{server_name}", 'sub' => 'user-1',
               'scope' => 'reports:read', 'iat' => now, 'exp' => now + 300 }
    ['/reports/2026', { 'Host' => server_name, 'Authorization' => "Bearer #{key.token('ES256', claims, 'typ' => 'at+jwt')}" }]
  end
end

private_nginx("sample_#{sample}", blocks.call(COPY)) do |nginx, result|
  result['answers'] = [[18358, name], [18358, COPY], [18359, COPY], [18359, name]].map do |port, made_for|
    path, fields = request.call(made_for)
    head = fields.map { |field, value| "#{field}: #{value}\r\n" }.join
    raw = nginx.exchange(nginx.tcp(port), "GET #{path} HTTP/1.0\r\n#{head}\r\n")
    lines, body = raw.split("\r\n\r\n", 2)
    status = lines.to_s[/\AHTTP\S+ (\d+)/, 1]
    status == '200' ? body.strip : status
  end.join(', ')
end

check = PrivateNginx.new("sample_#{sample}_same", blocks.call(name)).check
puts "same=#{check.include?('test is successful') ? 'nginx starts' : check[/\S+ has rules already/] || check.gsub("\n", ' ')}"

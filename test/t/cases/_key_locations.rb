#!/usr/bin/env ruby
# The locations of the samples that ask another server, in servers that the
# samples do not have: an nginx of its own (test/t/cases/_private_nginx.rb)
# with several servers that each have the location of a sample. It runs with
# CRuby, like the other helpers in this directory, for
# test/t/cases/signature_key_locations.rb.
#
# Usage: ruby test/t/cases/_key_locations.rb
#
# A location is the text of the file of its sample, in which only the URL of
# proxy_pass is another one, wherever the location writes that URL. Port 18358
# is the gateway, with a server for each name, and 18359 stands in for the
# servers that the locations ask. The set of keys that it answers depends on
# the path.
#
# The script prints these lines for each SAMPLE of SAMPLES, and the lines that
# private_nginx describes:
#
#   SAMPLE.issuers  what three requests got: one to a server whose issuer
#                   publishes the key a, with a token of a; one to a server
#                   whose issuer publishes the key b, at another path of the
#                   same host, with a token of b; and one to that server with a
#                   token that a signed in the name of the issuer of b

require 'json'
require_relative '_private_nginx'
require_relative '_signature_tokens'

GATEWAY = 18358
ASKED = 'http://127.0.0.1:18359'

# The file of the sample and the name of its location.
SAMPLES = {
  'tokens' => ['116-guide-remote-keys.conf', '/_jwks'],
  'agents' => ['120-guide-signed-agents.conf', '/_agents/example'],
  'mcp' => ['111-mcp-tool-authorization.conf', '/_jwks'],
}.freeze

ISSUER = 'https://auth.example.com'
KEYS = %w[a b].map { |name| [name, SignatureTokens::Key.new('P-256', "key-#{name}")] }.to_h

def sample_file(sample)
  File.read(File.expand_path("../../conf/conf.d/#{SAMPLES.fetch(sample)[0]}", __dir__))
end

# The location of the sample, for the path of the server that it asks.
def sample_location(sample, path)
  name = SAMPLES.fetch(sample)[1]
  text = sample_file(sample)[/^    location = #{Regexp.escape(name)} \{$.*?^    \}$/m]
  raise "no location #{name} in the sample #{sample}" if text.nil?

  text.gsub(text[/^ *proxy_pass (\S+);/, 1], ASKED + path)
end

# A server of the gateway with the location of the sample. / answers the
# subject of the token that comes with the request, or the reason why it is
# refused.
def key_server(sample, name, path)
  <<~CONF
    server {
        listen 127.0.0.1:18358;
        server_name #{name};
    #{sample_location(sample, path)}
        location / {
            mruby_content_handler_code '
              begin
                token = Nginx::Signature::JWT.bearer(Nginx::Request.new.headers_in["Authorization"])
                Nginx.rputs TOKENS["#{name}"].verify(token)["sub"]
              rescue Nginx::Signature::Error => e
                Nginx.rputs e.reason.to_s
              end
            ';
        }
    }
  CONF
end

# The rules of a server, whose keys have a dictionary of their own.
def key_rules(sample, name, issuer)
  <<~RUBY
    TOKENS["#{name}"] = Nginx::Signature::JWT.new(
      Nginx::Signature::RemoteKeys.new("#{SAMPLES.fetch(sample)[1]}", "#{name}"),
      algorithms: ["ES256"], issuer: "#{issuer}", audience: "https://api.example.com")
  RUBY
end

def set(name)
  JSON.generate('keys' => [KEYS.fetch(name).jwk])
end

def token(key, issuer = ISSUER)
  now = Time.now.to_i
  KEYS.fetch(key).token('ES256', 'iss' => issuer, 'aud' => 'https://api.example.com', 'sub' => "user of #{key}",
                                 'iat' => now, 'exp' => now + 3600)
end

servers = []
rules = []
SAMPLES.each_key do |sample|
  %w[a b].each do |key|
    servers << key_server(sample, "#{key}.#{sample}.test", "/#{sample}/#{key}")
    rules << key_rules(sample, "#{key}.#{sample}.test", "#{ISSUER}/#{key}")
  end
end

blocks = <<~CONF
  http {
      access_log off;
      #{servers.map { |server| "mruby_shared_dict #{server[/server_name (\S+);/, 1]} 256k;" }.join("\n    ")}
      #{SAMPLES.keys.map { |sample| sample_file(sample)[/^proxy_cache_path .*;$/] }.join("\n    ")}
      mruby_init_code '
        TOKENS = {}
        #{rules.join}
      ';
  #{servers.join}
      server {
          listen 127.0.0.1:18359;
          location ~ /a$ { return 200 '#{set('a')}'; }
          location ~ /b$ { return 200 '#{set('b')}'; }
      }
  }
CONF

private_nginx('key_locations', blocks) do |nginx, result|
  # "BODY" of a response with the status 200, and the status of another one.
  get = lambda do |host, path = '/', token = nil|
    fields = token ? "Authorization: Bearer #{token}\r\n" : ''
    raw = nginx.exchange(nginx.tcp(GATEWAY), "GET #{path} HTTP/1.0\r\nHost: #{host}\r\n#{fields}\r\n")
    head, body = raw.split("\r\n\r\n", 2)
    status = head.to_s[/\AHTTP\S+ (\d+)/, 1]
    status == '200' ? body : status
  end

  SAMPLES.each_key do |sample|
    result["#{sample}.issuers"] = [
      get.call("a.#{sample}.test", '/', token('a', "#{ISSUER}/a")),
      get.call("b.#{sample}.test", '/', token('b', "#{ISSUER}/b")),
      get.call("b.#{sample}.test", '/', token('a', "#{ISSUER}/b")),
    ].join(', ')
  end
end

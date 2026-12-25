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
# the path, and on the name in Host.
#
# The script prints these lines for each SAMPLE of SAMPLES, and the lines that
# private_nginx describes:
#
#   SAMPLE.issuers  what three requests got: one to a server whose issuer
#                   publishes the key a, with a token of a; one to a server
#                   whose issuer publishes the key b, at another path of the
#                   same host, with a token of b; and one to that server with a
#                   token that a signed in the name of the issuer of b
#   SAMPLE.upstream  the same three requests, to servers whose issuers are behind
#                   one upstream, which tells them apart by the Host. The name
#                   of the issuer stands in the place of each $proxy_host of the
#                   location, as the reference says for an upstream
#   SAMPLE.host     what two requests got from a server with a wildcard name,
#                   which sends the Host of the client's request to its own
#                   services: the first with another name in Host and a token
#                   of the key that the issuer gives for such a name, the
#                   second with a token of a
#   SAMPLE.host_asked  the Host and the X-Forwarded-For of the requests that
#                   the issuer got for these two
#   SAMPLE.redirect  what two requests got from a server that also has a
#                   location with "deny all": one to that location, and one
#                   with a token of a, whose keys the issuer answers with
#                   X-Accel-Redirect to that location. For the sample
#                   http_api, the second gives the response of the service that
#                   the location of the sample asks
#   SAMPLE.denied   how many requests the service behind "deny all" got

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
# The sample whose location asks another service.
HTTP_API = ['113-guide-http-api.conf', '/_introspect'].freeze

ISSUER = 'https://auth.example.com'
KEYS = %w[a b other].map { |name| [name, SignatureTokens::Key.new('P-256', "key-#{name}")] }.to_h

def sample_file(name)
  File.read(File.expand_path("../../conf/conf.d/#{name}", __dir__))
end

# The location of the sample, for the path of the server that it asks. With an
# issuer, it asks the upstream "issuers" by that name.
def sample_location(sample, path, issuer = nil)
  file, name = sample
  text = sample_file(file)[/^    location = #{Regexp.escape(name)} \{$.*?^    \}$/m]
  raise "no location #{name} in #{file}" if text.nil?

  location = text.gsub(text[/^ *proxy_pass (\S+);/, 1], (issuer ? 'http://issuers' : ASKED) + path)
  issuer ? location.gsub('$proxy_host', issuer) : location
end

# A server of the gateway with the location of the sample. / answers the
# subject of the token that comes with the request, or the reason why it is
# refused, with the rules and the dictionary of the name of the server.
def key_server(sample, name, path, server_name: "#{name}.test", more: '', issuer: nil)
  <<~CONF
    server {
        listen 127.0.0.1:18358;
        server_name #{server_name};
        #{more}
    #{sample_location(SAMPLES.fetch(sample), path, issuer)}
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

# A location of a server that nobody may ask from outside.
def denied(sample)
  "location = /denied { deny all; proxy_pass #{ASKED}/#{sample}/denied; }"
end

# The rules of a server, whose keys have a dictionary of their own.
def key_rules(sample, name, issuer)
  <<~RUBY
    TOKENS["#{name}"] = Nginx::Signature::JWT.new(
      Nginx::Signature::RemoteKeys.new("#{SAMPLES.fetch(sample)[1]}", "#{name}"),
      algorithms: ["ES256"], issuer: "#{issuer}", audience: "https://api.example.com")
  RUBY
end

def key_set(name)
  JSON.generate('keys' => [KEYS.fetch(name).jwk])
end

def token(key, issuer = ISSUER)
  now = Time.now.to_i
  KEYS.fetch(key).token('ES256', 'iss' => issuer, 'aud' => 'https://api.example.com', 'sub' => "user of #{key}",
                                 'iat' => now, 'exp' => now + 3600)
end

servers = []
rules = {}
SAMPLES.each_key do |sample|
  %w[a b].each do |key|
    servers << key_server(sample, "#{key}.#{sample}", "/#{sample}/#{key}")
    rules["#{key}.#{sample}"] = key_rules(sample, "#{key}.#{sample}", "#{ISSUER}/#{key}")
    servers << key_server(sample, "#{key}.upstream.#{sample}", "/#{sample}/keys", issuer: "#{key}.issuer.test")
    rules["#{key}.upstream.#{sample}"] = key_rules(sample, "#{key}.upstream.#{sample}", "#{ISSUER}/#{key}")
  end
  servers << key_server(sample, "host.#{sample}", "/#{sample}/host/a", server_name: "*.host.#{sample}.test",
                        more: 'proxy_set_header Host $host; proxy_set_header X-Forwarded-For $remote_addr;')
  rules["host.#{sample}"] = key_rules(sample, "host.#{sample}", ISSUER)
  servers << key_server(sample, "redirect.#{sample}", "/#{sample}/redirect/a", more: denied(sample))
  rules["redirect.#{sample}"] = key_rules(sample, "redirect.#{sample}", ISSUER)
end
servers << <<~CONF
  server {
      listen 127.0.0.1:18358;
      server_name redirect.http_api.test;
      #{denied('http_api')}
  #{sample_location(HTTP_API, '/http_api/redirect/service')}
      location / {
          mruby_content_handler_code '
            res = Nginx::Async::HTTP.sub_request "/_introspect", method: "POST", body: "token=none"
            Nginx.rputs res.status.to_s + " " + res.body
          ';
      }
  }
CONF

blocks = <<~CONF
  http {
      log_format asked '$uri $http_host $http_x_forwarded_for';
      #{rules.keys.map { |name| "mruby_shared_dict #{name} 256k;" }.join("\n    ")}
      #{SAMPLES.values.map { |file, _| sample_file(file)[/^proxy_cache_path .*;$/] }.join("\n    ")}
      mruby_init_code '
        TOKENS = {}
        #{rules.values.join}
      ';
      upstream issuers { server 127.0.0.1:18359; }
  #{servers.join}
      access_log asked.log asked;
      server {
          listen 127.0.0.1:18359 default_server;
          location ~ /redirect/a$ { add_header X-Accel-Redirect /denied; return 200 '#{key_set('a')}'; }
          location ~ /redirect/service$ { add_header X-Accel-Redirect /denied; return 200 'from the service'; }
          location ~ /denied$ { return 200 'behind deny all'; }
          location ~ /a$ { return 200 '#{key_set('a')}'; }
          location ~ /b$ { return 200 '#{key_set('b')}'; }
      }
      server { listen 127.0.0.1:18359; server_name a.issuer.test; return 200 '#{key_set('a')}'; }
      server { listen 127.0.0.1:18359; server_name b.issuer.test; return 200 '#{key_set('b')}'; }
      server {
          listen 127.0.0.1:18359;
          server_name *.test;
          return 200 '#{key_set('other')}';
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
    { 'issuers' => sample, 'upstream' => "upstream.#{sample}" }.each do |what, names|
      result["#{sample}.#{what}"] = [
        get.call("a.#{names}.test", '/', token('a', "#{ISSUER}/a")),
        get.call("b.#{names}.test", '/', token('b', "#{ISSUER}/b")),
        get.call("b.#{names}.test", '/', token('a', "#{ISSUER}/b")),
      ].join(', ')
    end
    result["#{sample}.host"] = [
      get.call("other.host.#{sample}.test", '/', token('other')),
      get.call("www.host.#{sample}.test", '/', token('a')),
    ].join(', ')
  end
  [*SAMPLES.keys, 'http_api'].each do |sample|
    result["#{sample}.redirect"] = [
      get.call("redirect.#{sample}.test", '/denied'),
      get.call("redirect.#{sample}.test", '/', token('a')),
    ].join(', ')
  end
end

# nginx has ended, so its access log is complete.
asked = File.read(File.join(ENV.fetch('NGINX_INSTALL_DIR'), 'private_nginx', 'key_locations', 'asked.log'))
SAMPLES.each_key do |sample|
  puts "#{sample}.host_asked=#{asked.scan(%r{^/#{sample}/host/a (.*)$}).join(', ')}"
end
[*SAMPLES.keys, 'http_api'].each do |sample|
  puts "#{sample}.denied=#{asked.scan(%r{^/#{sample}/denied }).size}"
end

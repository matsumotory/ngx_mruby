#!/usr/bin/env ruby
# Runs an nginx of its own (test/t/cases/_private_nginx.rb) with an upstream
# block that has mruby_upstream_keepalive, three locations that send requests
# to it with different TLS settings, and the TLS server of the upstream. It
# runs with CRuby, like the other helpers in this directory, for
# test/t/cases/upstream_keepalive_location.rb.
#
# Usage: ruby test/t/cases/_upstream_keepalive_location.rb NAME DIRECTIVE
#
# NAME is that of the nginx, and DIRECTIVE the mruby_upstream_keepalive line of
# the block. "keepalive 0" stops nginx from keeping the connections itself.
#
# Ports: 18370 for the locations and 18371 for the TLS server, both in one
# nginx. The certificates are those that test.sh makes in html/: localhost.crt
# for the server, for the client, and as the authority of the server for
# clients, and dummy.crt, which signed neither.
#
# The script prints "requests", the answers to a request to each location in
# turn: the status, what the server says about the certificate of the client,
# and the number of the request on its connection. Then come the lines that
# private_nginx describes.

require_relative '_private_nginx'

html = File.join(ENV.fetch('NGINX_INSTALL_DIR'), 'html')
name, directive = ARGV
private_nginx(name, <<~CONF) do |nginx, result|
  http {
      access_log off;
      upstream kept {
          server 127.0.0.1:18371;
          keepalive 0;
          #{directive}
      }
      server {
          listen 127.0.0.1:18370;
          proxy_http_version 1.1;
          proxy_set_header Connection "";
          proxy_ssl_session_reuse off;

          location = /certificate {
              proxy_ssl_certificate #{html}/localhost.crt;
              proxy_ssl_certificate_key #{html}/localhost.key;
              proxy_pass https://kept/;
          }
          location = /none {
              proxy_pass https://kept/;
          }
          # the certificate of the server is not of this authority
          location = /verify {
              proxy_ssl_verify on;
              proxy_ssl_trusted_certificate #{html}/dummy.crt;
              proxy_pass https://kept/;
          }
      }
      server {
          listen 127.0.0.1:18371 ssl;
          ssl_certificate #{html}/localhost.crt;
          ssl_certificate_key #{html}/localhost.key;
          ssl_verify_client optional;
          ssl_client_certificate #{html}/localhost.crt;
          location / {
              return 200 "$ssl_client_verify $connection_requests";
          }
      }
  }
CONF
  answers = %w[certificate none verify certificate none].map do |path|
    raw = nginx.exchange(nginx.tcp(18370), "GET /#{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
    head, body = raw.split("\r\n\r\n", 2)
    status = head.to_s[%r{\AHTTP/1\.1 (\d+)}, 1]
    status == '200' ? "#{status} #{body}" : status
  end
  result['requests'] = answers.join('|')
end

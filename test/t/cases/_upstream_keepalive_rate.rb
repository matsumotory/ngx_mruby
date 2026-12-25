#!/usr/bin/env ruby
# Runs an nginx of its own (test/t/cases/_private_nginx.rb) with an upstream
# block that has mruby_upstream_keepalive, in front of an upstream that keeps
# its connections, and sends two requests, one after the other, to a location
# with proxy_limit_rate. It runs with CRuby, like the other helpers in this
# directory, for test/t/cases/upstream_keepalive_rate.rb.
#
# Usage: ruby test/t/cases/_upstream_keepalive_rate.rb
#
# Ports: 18370 for nginx and 18371 for the upstream.
#
# nginx 1.29.7 and later keep the connections to an upstream themselves unless
# the block has "keepalive 0", which the versions before it do not accept.
#
# The script prints "first" and "second", each with the status, the number of
# the upstream connection and the length of the body of the response, and the
# lines that private_nginx describes. A response that does not come within
# PrivateNginx::LIMIT seconds is an "error".

require_relative '_private_nginx'

# The body arrives after the header, so that nginx reads it on its own, at the
# rate of proxy_limit_rate, and in one read: it is shorter than the bytes of a
# second.
BODY_LENGTH = 900

upstream = TCPServer.new('127.0.0.1', 18371)
Thread.new do
  number = 0
  loop do
    Thread.new(upstream.accept, number += 1) do |sock, n|
      loop do
        head = ''.b
        head << sock.readpartial(4096) until head.include?("\r\n\r\n")
        sock.write("HTTP/1.1 200 OK\r\nContent-Length: #{BODY_LENGTH}\r\nX-Connection: #{n}\r\n\r\n")
        sleep 0.2
        sock.write('b' * BODY_LENGTH)
      end
    rescue EOFError, Errno::ECONNRESET, Errno::EPIPE
      sock.close
    end
  end
end

version = `#{File.join(ENV.fetch('NGINX_INSTALL_DIR'), 'sbin', 'nginx')} -v 2>&1`[%r{nginx/([\d.]+)}, 1]
own_keepalive = Gem::Version.new(version) >= Gem::Version.new('1.29.7')

private_nginx('upstream_keepalive_rate', <<~CONF) do |nginx, result|
  http {
      access_log off;
      upstream kept {
          server 127.0.0.1:18371;
          #{'keepalive 0;' if own_keepalive}
          mruby_upstream_keepalive 4;
      }
      server {
          listen 127.0.0.1:18370;
          proxy_http_version 1.1;
          proxy_set_header Connection "";
          location / {
              proxy_limit_rate 1k;
              proxy_pass http://kept;
          }
      }
  }
CONF
  %w[first second].each do |key|
    raw = nginx.exchange(nginx.tcp(18370), "GET /#{key} HTTP/1.0\r\nHost: localhost\r\n\r\n")
    head, body = raw.split("\r\n\r\n", 2)
    result[key] = [head.to_s[%r{\AHTTP/1\.1 (\d+)}, 1], head.to_s[/^X-Connection: (\d+)/, 1], body.to_s.bytesize].join(' ')
  end
end

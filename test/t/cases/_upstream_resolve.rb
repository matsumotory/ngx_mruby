#!/usr/bin/env ruby
# Runs an nginx of its own (test/t/cases/_private_nginx.rb) whose upstream
# blocks have a zone and a server with the parameter resolve, and a DNS
# server whose answer for the name changes while a handler waits, and prints
# which servers the handler saw. It runs with CRuby, like the other helpers
# in this directory, for test/t/cases/upstream_resolve.rb.
#
# Usage: ruby test/t/cases/_upstream_resolve.rb
#
# Ports: 18372 (UDP) for the DNS server, 18373 for the HTTP request and 18374
# for the stream session. Nothing listens on 18375, the port of the upstream
# server, because no request is sent to it.
#
# The answer is 127.0.0.1 first, then that the name does not exist, then
# 127.0.0.2. The code of each side creates its object once, and reads the
# server from it until it has seen three values, or for about 20 seconds. The
# script prints them as "http=VALUES" and "stream=VALUES", with the values as
# Array#inspect writes them, and the lines that private_nginx describes.

require_relative '_private_nginx'

DNS_PORT = 18372
NAME = 'up.example.test'

# Answers each question for an address with the current answer, or with
# NXDOMAIN when it is nil. The two resolvers of nginx, that of http {} and
# that of stream {}, have a socket each.
class DnsServer
  attr_writer :answer

  def initialize(answer)
    @answer = answer
    @missing = Hash.new(0)
    @socket = UDPSocket.new
    @socket.bind('127.0.0.1', DNS_PORT)
    Thread.new { serve }
  end

  # Whether each of the two resolvers got NXDOMAIN twice. nginx asks again
  # about a second after an answer, so the first one has been in use then.
  def missing_twice?
    @missing.count { |_, n| n >= 2 } >= 2
  end

  private

  def serve
    loop do
      query, from = @socket.recvfrom(512)
      question = query[12..(query.index("\0".b, 12) + 4)]
      if @answer
        @socket.send(query[0, 2] + [0x8180, 1, 1, 0, 0].pack('n*') + question +
                     [0xc00c, 1, 1, 1, 4].pack('nnnNn') + @answer.split('.').map(&:to_i).pack('C4'), 0, from[3], from[1])
      else
        @socket.send(query[0, 2] + [0x8183, 1, 0, 0, 0].pack('n*') + question, 0, from[3], from[1])
        @missing[from[1]] += 1
      end
    end
  end
end

# The code of a side: new creates the object, server reads its server, and
# sleep waits.
def watch(new, server, sleep, log)
  <<~RUBY
    u = nil
    rounds = 0
    until u || rounds == 200
        begin
          u = #{new} "resolved"
        rescue RuntimeError
          u = nil
        end
        #{sleep} 100
        rounds += 1
    end
    seen = [u.#{server}]
    #{log} "first server read"
    while seen.size < 3 && rounds < 200
        #{sleep} 100
        rounds += 1
        now = u.#{server}
        seen << now unless now == seen.last
    end
    #{log} "servers=" + seen.inspect
  RUBY
end

# The upstream of a side, in a zone of its own.
def upstream(zone)
  <<~CONF
    resolver 127.0.0.1:#{DNS_PORT} valid=1s ipv6=off;
    resolver_timeout 1s;

    upstream resolved {
        zone #{zone} 64k;
        server #{NAME}:18375 resolve;
    }
  CONF
end

def wait_until(what)
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + PrivateNginx::LIMIT
  until yield
    raise "#{what} within #{PrivateNginx::LIMIT} seconds" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

    sleep 0.05
  end
end

dns = DnsServer.new('127.0.0.1')
private_nginx('upstream_resolve', <<~CONF) do |nginx, result|
  http {
      #{upstream('http_resolved')}
      server {
          listen 127.0.0.1:18373;
          location / {
              mruby_content_handler_code '
                  #{watch('Nginx::Upstream.new', 'server', 'Nginx::Async.sleep', 'Nginx.log Nginx::LOG_NOTICE, "http " +')}
                  Nginx.rputs seen.inspect
              ';
          }
      }
  }

  stream {
      #{upstream('stream_resolved')}
      server {
          listen 127.0.0.1:18374;
          mruby_stream_code '
              #{watch('Nginx::Stream::Connection.new', 'upstream_server', 'Nginx::Stream::Async.sleep',
                      'Nginx::Stream.log Nginx::Stream::LOG_NOTICE, "stream " +')}
          ';
          return "";
      }
  }
CONF
  http = Thread.new { nginx.exchange(nginx.tcp(18373), "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n") }
  stream = Thread.new { nginx.exchange(nginx.tcp(18374)) }
  wait_until('no first server') { nginx.logged(/\] \d+#\d+: \*\d+ (?:http|stream) first server read/).size == 2 }
  dns.answer = nil
  wait_until('no two answers without an address to each resolver') { dns.missing_twice? }
  dns.answer = '127.0.0.2'

  result['http'] = http.value.split("\r\n\r\n", 2)[1]
  stream.value
  result['stream'] = nginx.logged(/stream servers=(\[["0-9.:, nil]*\])/).join('|')
end

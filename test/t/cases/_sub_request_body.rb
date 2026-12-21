#!/usr/bin/env ruby
# Mock upstream and client for test/t/cases/async_sub_request_body.rb. It runs
# with CRuby, like test/t/cases/_tcp_client.rb.
#
# Usage: ruby test/t/cases/_sub_request_body.rb PATH
#
# It starts an HTTP upstream on 127.0.0.1:18275 that answers every request
# with status 200 and a body in two parts, and writes the second part WAIT
# seconds after the first, so that nginx reads the body in more than one
# read. The request path chooses the body:
#   /length  "first part of the body;" and "second part of the body.", with
#            a Content-Length
#   /close   the same parts, without a Content-Length: the upstream ends the
#            body by closing the connection
#   /large   3000 times "a" and 3000 times "b", with a Content-Length
# Then it sends GET PATH to the test nginx on 127.0.0.1:18273 and prints
# "STATUS|BODY" of the response, "closed" when nginx closes the connection
# without a response, or "error: REASON" when there is no response within
# LIMIT seconds.
#
# LIMIT only bounds a run that already fails. It is long enough for nginx
# under valgrind.

require 'socket'
require 'net/http'

NGINX = 18273
UPSTREAM = 18275
PARTS = {
  '/length' => ['first part of the body;', 'second part of the body.'],
  '/close' => ['first part of the body;', 'second part of the body.'],
  '/large' => ['a' * 3000, 'b' * 3000],
}.freeze
WAIT = 0.3
LIMIT = 30

def answer(sock)
  head = +''
  head << sock.readpartial(4096) until head.include?("\r\n\r\n")
  path = head[/\A[A-Z]+ (\S+)/, 1]
  first, second = PARTS.fetch(path)
  header = +"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n"
  header << "Content-Length: #{first.bytesize + second.bytesize}\r\n" unless path == '/close'
  sock.write(header + "\r\n" + first)
  sock.flush
  sleep WAIT
  sock.write(second)
rescue IOError, SystemCallError, KeyError
  nil
ensure
  sock.close
end

server = TCPServer.new('127.0.0.1', UPSTREAM)
Thread.new do
  loop do
    sock = server.accept
    Thread.new(sock) { |s| answer(s) }
  end
rescue IOError
  nil
end

begin
  http = Net::HTTP.new('127.0.0.1', NGINX)
  http.open_timeout = LIMIT
  http.read_timeout = LIMIT
  http.max_retries = 0 # Net::HTTP sends a GET again after EOFError otherwise
  res = http.start { http.get(ARGV[0]) }
  puts "#{res.code}|#{res.body}"
rescue EOFError, Errno::ECONNRESET
  puts 'closed'
rescue StandardError => e
  puts "error: #{e.class}: #{e.message}"
ensure
  server.close
end

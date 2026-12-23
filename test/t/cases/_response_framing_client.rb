#!/usr/bin/env ruby
# Client and raw upstream for test/t/cases/response_framing.rb (CRuby).
#
# Usage: ruby test/t/cases/_response_framing_client.rb HEX_PAYLOAD [rss]
#
# It starts an upstream on 127.0.0.1:18319 in this process, sends the payload,
# decoded from hex, to nginx on 18300, reads until nginx closes the connection
# or LIMIT seconds pass, and prints "STATUS:MILLISECONDS:HEX": how the
# connection ended (EOF, RESET, REFUSED or TIMEOUT), the time from the write
# to that end, and everything the client received, encoded as hex. With rss,
# ":KILOBYTES" follows: how much the resident memory of the test nginx (the
# pid in logs/nginx.pid) grew during the exchange at most.
#
# The upstream answers each request with the bytes of ANSWERS for its path, the
# pieces of an Array one after the other, and closes the connection.

require 'socket'

LIMIT = 60
PORT = 18300
UPSTREAM_PORT = 18319

# A body of 200000 bytes, which nginx reads in many buffers
LONG = '0123456789' * 20_000

ANSWERS = {
  '/ok' => "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nupstream!",
  '/empty' => "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
  '/chunked' => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nupstream!\r\n0\r\n\r\n",
  '/pieces' => ["HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", *["5\r\npiece\r\n"] * 20, "0\r\n\r\n"],
  '/not_found' => "HTTP/1.1 404 Nothing Here\r\nContent-Length: 9\r\n\r\nupstream!",
  '/long' => "HTTP/1.1 200 OK\r\nContent-Length: #{LONG.bytesize}\r\n\r\n#{LONG}",
  '/short' => "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789",
  '/huge' => "HTTP/1.1 200 OK\r\nContent-Length: 200000000\r\n\r\nabc",
  '/no_content' => "HTTP/1.1 204 No Content\r\n\r\n",
  '/no_content_length' => "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
  '/not_modified' => "HTTP/1.1 304 Not Modified\r\nETag: \"x\"\r\n\r\n",
  '/not_modified_length' => "HTTP/1.1 304 Not Modified\r\nETag: \"x\"\r\nContent-Length: 9\r\n\r\n",
  '/scgi_not_modified' => "Status: 304\r\nETag: \"x\"\r\nContent-Length: 9\r\n\r\n"
}.freeze

# The memory of a process in kilobytes
def rss(pid)
  File.read("/proc/#{pid}/status")[/^VmRSS:\s+(\d+)/, 1].to_i
rescue Errno::ENOENT
  `ps -o rss= -p #{pid}`.to_i
end

def now
  Process.clock_gettime(Process::CLOCK_MONOTONIC)
end

def answer(sock)
  head = +''
  head << sock.readpartial(65_536) until head.include?("\r\n\r\n") || head.end_with?("\0,")
  method, path = head.split(' ', 3)
  # a request of the SCGI protocol: the length of its parameters, a colon, the
  # parameters with a NUL after each name and value, and a comma
  method, path = 'GET', head[/\0REQUEST_PATH\0([^\0]*)\0/, 1] if head.start_with?(/\d+:/)
  pieces = Array(ANSWERS.fetch(path))
  # a response to HEAD ends at its header
  pieces = [pieces[0][0, pieces[0].index("\r\n\r\n") + 4]] if method == 'HEAD'
  sock.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
  pieces.each_with_index do |piece, i|
    sleep 0.01 if i > 0
    sock.write(piece)
  end
rescue IOError, SystemCallError
  nil
ensure
  sock.close
end

upstream = TCPServer.new('127.0.0.1', UPSTREAM_PORT)
Thread.new { loop { Thread.new(upstream.accept) { |sock| answer(sock) } } }

if ARGV[1] == 'rss'
  pid = File.read(File.join(ENV.fetch('NGINX_INSTALL_DIR'), 'logs', 'nginx.pid')).to_i
  rss_before = rss_most = rss(pid)
  Thread.new do
    loop do
      rss_most = [rss_most, rss(pid)].max
      sleep 0.01
    end
  end
end

payload = [ARGV.fetch(0)].pack('H*')
received = ''.b
started = now
status =
  begin
    Socket.tcp('127.0.0.1', PORT, connect_timeout: LIMIT) do |sock|
      sock.write(payload)
      loop do
        remaining = started + LIMIT - now
        break 'TIMEOUT' if remaining <= 0 || !IO.select([sock], nil, nil, remaining)

        chunk = sock.read_nonblock(65_536, exception: false)
        break 'EOF' if chunk.nil?

        received << chunk unless chunk == :wait_readable
      end
    end
  rescue Errno::ECONNRESET
    'RESET'
  rescue Errno::ECONNREFUSED
    'REFUSED'
  end

line = "#{status}:#{((now - started) * 1000).round}:#{received.unpack1('H*')}"
line << ":#{rss_most - rss_before}" if rss_before
puts line

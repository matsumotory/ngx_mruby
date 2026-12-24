#!/usr/bin/env ruby
# Client and raw upstream for test/t/cases/response_framing.rb (CRuby).
#
# Usage: ruby test/t/cases/_response_framing_client.rb HEX_PAYLOAD [rss|front|tunnel]
#
# It starts an upstream on 127.0.0.1:18319 in this process, sends the payload,
# decoded from hex, to nginx on 18300, reads until nginx closes the connection
# or LIMIT seconds pass, and prints "STATUS:MILLISECONDS:HEX": how the
# connection ended (EOF, RESET, REFUSED or TIMEOUT), the time from the write
# to that end, and everything the client received, encoded as hex. With rss,
# ":KILOBYTES" follows: how much the resident memory of the test nginx (the
# pid in logs/nginx.pid) grew during the exchange at most. With tunnel, the
# payload goes to the server with tunnel_pass on 18317. With front, HEX_PAYLOAD
# is one payload or more, with commas between them: each goes, when the one
# before it has ended, on a connection of its own to the proxy on 18316, which
# keeps one connection to 18300 for all of them, and the script prints one
# line for each.
#
# The upstream answers each request with the bytes of ANSWERS for its path, the
# pieces of an Array one after the other, and closes the connection. For a
# request of the FastCGI protocol, the body is sent END_AFTER seconds before
# the record that ends the response, which does not come for /fastcgi_cut. After
# a 101, it sends back what it reads.
# The paths of PARTS have a body that it sends in the ranges that are asked.

require 'socket'

LIMIT = 60
PORT = { 'front' => 18316, 'tunnel' => 18317 }.fetch(ARGV[1], 18300)
UPSTREAM_PORT = 18319
END_AFTER = 0.5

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
  '/typed' => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 9\r\n\r\nupstream!",
  # "upstream!" in the gzip format
  '/gzipped' => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: 29\r\n\r\n".b +
                ['1f8b08000000000002ff2b2d282e294a4dcc550400f8969be709000000'].pack('H*'),
  '/fastcgi' => "Content-Type: text/html\r\nContent-Length: 9\r\n\r\nupstream!",
  # nginx keeps this one in its cache; without an ETag, it would copy zero bytes
  # from a null pointer there (UndefinedBehaviorSanitizer)
  '/fastcgi_short' => "ETag: \"x\"\r\nContent-Length: 100\r\n\r\n0123456789",
  '/fastcgi_cut' => "Content-Length: 100\r\n\r\n0123456789",
  '/fastcgi_header' => "Content-Length: 9\r\n\r\n",
  '/fastcgi_not_modified' => "Status: 304\r\nETag: \"x\"\r\nContent-Length: 9\r\n\r\n",
  # after the header, bytes that end a chunked body
  '/switch' => "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n0\r\n\r\n",
  '/switch_length' =>
    "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
  '/scgi_not_modified' => "Status: 304\r\nETag: \"x\"\r\nContent-Length: 9\r\n\r\n"
}.freeze

PARTS = '0123456789abcdefghijABCDEFGHIJ'

# An event stream with one event in each part
EVENTS = "data: a1\n\ndata: b2\n\ndata: c3\n\n"

# The answer to a request for a range of PARTS, with the start of the range in
# X-Part. The second part of /parts_short ends before its length, that of
# /parts_less has a Content-Length below its range, those of /parts_error and
# /parts_not_found are a 500 and a 404, that of /parts_close is no answer, and
# those of /parts_accel and /parts_accel_filtered name another location. The
# first part of /parts_long_first and the second of /parts_long_second are longer
# than their range: the first has the whole body, the second the rest of it.
# /parts_events has the parts of EVENTS. No part of /parts_none comes.
def part(path, head)
  return [] if path == '/parts_none'

  first = head[/^Range: bytes=(\d+)-/i, 1].to_i
  return part_of_length(path, first, head) if path.start_with?('/parts_length/')

  whole = path == '/parts_events' ? EVENTS : PARTS
  body = whole[first, 10]
  body = PARTS[first..-1] if path == (first == 0 ? '/parts_long_first' : '/parts_long_second')
  length = body.bytesize
  if first == 10
    case path
    when '/parts_error' then return "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"
    when '/parts_not_found' then return "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
    when '/parts_close' then return []
    when '/parts_accel', '/parts_accel_filtered'
      return "HTTP/1.1 200 OK\r\nX-Accel-Redirect: #{path.sub('/parts_accel', '/slice_page')}\r\nContent-Length: 0\r\n\r\n"
    end
    body = body[0, 5] if path == '/parts_short' || path == '/parts_less'
    length = 5 if path == '/parts_less'
  end
  ["HTTP/1.1 206 Partial Content\r\nX-Part: #{first}\r\nContent-Length: #{length}\r\n" \
   "#{"Content-Type: text/event-stream\r\n" if whole == EVENTS}" \
   "Content-Range: bytes #{first}-#{first + 9}/#{whole.bytesize}\r\n\r\n#{body[0, 3]}", body[3..-1]]
end

# The answer to a request for a range of a body whose length is A when nginx asks
# for the first part and B for the others, for the path /parts_length/A/B: the
# body has got another length in between. With "none" as B, the other parts
# have no Content-Range. Each part has the ETag that X-ETag names, if any. A
# cache keeps the first part only.
def part_of_length(path, first, head)
  length = path.split('/')[first == 0 ? 2 : 3]
  body = (PARTS * 3)[first...(length == 'none' ? first + 10 : [first + 10, length.to_i].min)].to_s
  if body.empty?
    return "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */#{length}\r\nContent-Length: 0\r\n\r\n"
  end

  fields = "Content-Length: #{body.bytesize}\r\n"
  fields += "Content-Range: bytes #{first}-#{first + body.bytesize - 1}/#{length}\r\n" unless length == 'none'
  etag = head[/^X-ETag: ([^\r]+)/i, 1]
  fields += "ETag: #{etag}\r\n" if etag
  fields += "X-Accel-Expires: 0\r\n" if first > 0
  "HTTP/1.1 206 Partial Content\r\n#{fields}\r\n#{body}"
end

# The answer to a request of the FastCGI protocol: a record with the response,
# and later the records that end it
def answer_fastcgi(sock, head)
  # the records of the client end with an empty one of the type STDIN
  head << sock.readpartial(65_536) until head.end_with?("\x01\x05\0\x01\0\0\0\0".b)
  path = head[%r{REQUEST_PATH(/[a-z_]+)}, 1]
  out = ANSWERS.fetch(path)
  sock.write([1, 6, 1, out.bytesize, 0, 0].pack('CCnnCC') + out)
  return if path == '/fastcgi_cut'

  sleep END_AFTER
  sock.write([1, 6, 1, 0, 0, 0].pack('CCnnCC') + [1, 3, 1, 8, 0, 0].pack('CCnnCC') + "\0" * 8)
end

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
  head = sock.readpartial(65_536)
  return answer_fastcgi(sock, head) if head.start_with?("\x01")

  head << sock.readpartial(65_536) until head.include?("\r\n\r\n") || head.end_with?("\0,")
  method, path = head.split(' ', 3)
  # a request of the SCGI protocol: the length of its parameters, a colon, the
  # parameters with a NUL after each name and value, and a comma
  method, path = 'GET', head[/\0REQUEST_PATH\0([^\0]*)\0/, 1] if head.start_with?(/\d+:/)
  pieces = Array(path.start_with?('/parts') ? part(path, head) : ANSWERS.fetch(path))
  # a response to HEAD ends at its header
  pieces = [pieces[0][0, pieces[0].index("\r\n\r\n") + 4]] if method == 'HEAD'
  sock.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
  pieces.each_with_index do |piece, i|
    sleep 0.01 if i > 0
    sock.write(piece)
  end
  return unless path.start_with?('/switch')

  # what the client sent after its request, in one answer
  got = +''
  got << sock.readpartial(65_536) while IO.select([sock], nil, nil, 1) && !got.end_with?("\r\n\r\n")
  sock.write("got #{got}")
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

ARGV.fetch(0).split(',').each do |hex|
  payload = [hex].pack('H*')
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
end

#!/usr/bin/env ruby
# The client and the two upstream servers of
# test/t/cases/upstream_server_request.rb. It runs with CRuby, so that one
# process holds the response to one request back while it sends another.
#
# Usage: ruby test/t/cases/_upstream_server_request.rb
#
# The upstream servers "a" (127.0.0.1:18341) and "b" (127.0.0.1:18342) keep
# their connections and answer each request with one line: the name of the
# server, the number of the connection, the request line without the version,
# and the body. A request whose path ends in /hold gets its response when the
# client side asks for it. The requests go to 127.0.0.1:18340
# (test/conf/conf.d/125-upstream-server-request.conf).
#
# It prints one "key=value" line for each response, "error=..." when a step
# failed. The value is the line above, then " via " and the header
# X-Upstream-Addr of the response with the names of the servers in place of
# their addresses, and " read " and X-Read when the response has it.
#
#   NAME_hold, NAME_other, NAME_next, NAME_back
#     for NAME in plain, keepalive and mruby, four requests: "hold" sets a and
#     has its response held back, "other" sets b meanwhile, "next" sets b
#     after the response to "hold", and "back" sets a again
#   unset_plain_b, unset_plain_a
#     a request that sets no server, after one that set b, and after one that
#     set a
#   unset_mruby_hold, unset_mruby_other, unset_mruby_next
#     the first three of the four requests above, where the first sets no
#     server and goes to a, the server that the worker set last
#   wait_body, wait_named, wait_sleep, wait_subrequest
#     a request that sets a and waits before nginx connects, while another
#     request sets b
#   both
#     a request that sets a, after its subrequest has set b; the answer to the
#     subrequest is the value that is read
#   page_before, page_in_set, page_after, page_in_unset, page_read
#     the parts of a page that sets a, each from a subrequest, without " via ":
#     one before and one after the subrequest that sets b, one that the latter
#     sends itself, one from a subrequest that sets none, and the server that
#     a subrequest reads
#   backup
#     a request that sets a server that refuses the connection, in front of a
#     backup server

require 'socket'

LIMIT = 30 # seconds for each step; it only bounds a run that already fails
PORT = 18340
SERVERS = { 'a' => 18341, 'b' => 18342 }.freeze
CLOSED = 18344

def now
  Process.clock_gettime(Process::CLOCK_MONOTONIC)
end

# Reads from sock until the block returns something for the bytes so far.
def read_until(sock, data = ''.b)
  deadline = now + LIMIT
  loop do
    found = yield data
    return found if found

    remaining = deadline - now
    raise 'no answer in time' if remaining <= 0 || !IO.select([sock], nil, nil, remaining)

    data << sock.readpartial(65_536)
  end
end

# The head and the body of the message at the start of data, when it is
# complete. Every message of this test has a Content-Length or no body.
def message(data)
  head, rest = data.split("\r\n\r\n", 2)
  return if rest.nil?

  length = head[/^content-length: *(\d+)/i, 1].to_i
  [head, rest.byteslice(0, length)] if rest.bytesize >= length
end

class Upstream
  def initialize(name, port)
    @name = name
    @server = TCPServer.new('127.0.0.1', port)
    @held = Queue.new
    @release = Queue.new
    @count = 0
    Thread.new do
      loop do
        sock = @server.accept
        number = (@count += 1)
        Thread.new { serve(sock, number) }
      end
    end
  end

  def serve(sock, number)
    loop do
      head, body = read_until(sock) { |data| message(data) }
      line = head.lines.first.split(' ')[0, 2].join(' ')
      if line.end_with?('/hold') || line.include?('/hold?')
        @held << line
        @release.pop
      end
      answer = "#{@name} conn=#{number} #{line}#{" #{body}" unless body.empty?}"
      sock.write("HTTP/1.1 200 OK\r\nContent-Length: #{answer.bytesize}\r\n\r\n#{answer}")
    end
  rescue EOFError, SystemCallError, RuntimeError
    sock.close
  end

  # Waits until a request is held back.
  def wait_held
    deadline = now + LIMIT
    while @held.empty?
      raise "#{@name} got no request to hold" if now > deadline

      sleep 0.01
    end
    @held.pop
  end

  def release
    @release << true
  end
end

def connect
  Socket.tcp('127.0.0.1', PORT, connect_timeout: LIMIT)
end

def get_head(path)
  "GET #{path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
end

def names(addresses)
  SERVERS.each { |name, port| addresses = addresses.gsub("127.0.0.1:#{port}", name) }
  addresses.gsub("127.0.0.1:#{CLOSED}", 'closed')
end

def answer(sock)
  head, body = read_until(sock) { |data| message(data) }
  sock.close
  status = head[/\AHTTP\S+ (\d+)/, 1]
  result = status == '200' ? body : "status #{status}"
  address = head[/^x-upstream-addr: *(.*?)\r?$/i, 1]
  result += " via #{names(address)}" if address
  read = head[/^x-read: *(.*?)\r?$/i, 1]
  result += " read #{names(read)}" if read
  result
end

def send_get(path)
  sock = connect
  sock.write(get_head(path))
  sock
end

def get(path)
  answer(send_get(path))
end

# The parts of the page at path. Its response has no length, and nginx closes
# the connection of an HTTP/1.0 request after it.
def get_page(path)
  sock = connect
  sock.write("GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
  page = nil
  begin
    read_until(sock) do |data|
      page = data
      nil # goes on to the end of the connection
    end
  rescue EOFError
    sock.close
  end
  names(page.split("\r\n\r\n", 2)[1]).split(';')
end

def report(key, value)
  puts "#{key}=#{value}"
end

# A request that waits for its response while another one sets b, and one more
# that sets b after it. The upstream connection of the first one, which nginx
# may keep, is one to a.
def overlap(servers, key, first, location)
  held = send_get(first)
  servers['a'].wait_held
  report "#{key}_other", get("#{location}/other?to=b")
  servers['a'].release
  report "#{key}_hold", answer(held)
  report "#{key}_next", get("#{location}/next?to=b")
end

# A POST that sets a and whose body is sent after another request has set b.
# nginx answers "100 Continue" when it starts to read the body, after the
# handler of the request.
def wait_body(key, location)
  sock = connect
  sock.write("POST #{location}/first?to=a HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n" \
             "Content-Length: 4\r\nExpect: 100-continue\r\n\r\n")
  read_until(sock) { |data| data.end_with?("\r\n\r\n") }
  report "#{key}_other", get('/wait/body/other?to=b')
  sock.write('body')
  report key, answer(sock)
end

# A request whose handler sets a and then waits for one second, and another
# one that sets b in the meantime.
def wait_handler(key, location)
  sock = send_get("#{location}/first?to=a")
  sleep 0.2
  report "#{key}_other", get('/wait/body/other?to=b')
  report key, answer(sock)
end

begin
  servers = SERVERS.to_h { |name, port| [name, Upstream.new(name, port)] }

  %w[plain keepalive mruby].each do |name|
    overlap(servers, name, "/#{name}/hold?to=a", "/#{name}")
    report "#{name}_back", get("/#{name}/back?to=a")
  end

  get('/plain/set?to=b')
  report 'unset_plain_b', get('/unset/plain/one')
  get('/plain/set?to=a')
  report 'unset_plain_a', get('/unset/plain/two')
  overlap(servers, 'unset_mruby', '/unset/mruby/hold', '/mruby')

  wait_body('wait_body', '/wait/body')
  wait_body('wait_named', '/wait/named')
  wait_handler('wait_sleep', '/wait/sleep')
  wait_handler('wait_subrequest', '/wait/subrequest')

  report 'both', get('/both/one')
  %w[before in_set after in_unset read].zip(get_page('/page')) { |key, value| report "page_#{key}", value }

  report 'backup', get('/backup/one')
rescue StandardError => e
  report 'error', "#{e.class}: #{e.message}".tr("\n", ' ')
end

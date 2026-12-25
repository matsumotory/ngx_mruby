#!/usr/bin/env ruby
# Sends requests for the cases that check where Nginx.redirect takes a request
# (test/t/cases/redirect_later_access.rb, for example) and for
# test/t/cases/sub_request_send_timeout.rb. Each request goes out
# on a connection of its own, all of them at the same time, and a request to
# NEXT follows it on the same connection.
#
# Usage: ruby test/t/cases/_redirect_client.rb NEXT PORT/PATH...
#
# The environment variable REQUEST_HOST names the server of the port
# ("localhost" without it).
#
# It prints one line for each PORT/PATH: the argument, a tab, and the status
# and the body of the first response, those of the second one, the bytes after
# it and how the connection ended (EOF, RESET or TIMEOUT), joined with "|". An
# HTML page is printed as "a page". A response that did not come is "none".

require 'socket'

LIMIT = 60 # seconds for a connection; the cases expect EOF

HOST = ENV['REQUEST_HOST'] || 'localhost'

NEXT = ARGV.shift

# Takes a chunked body off rest: [body, the bytes after it]. " (cut)" follows
# a body without its last chunk.
def dechunk(rest)
  body = +''.b
  while (size = rest[/\A(\h+)\r\n/, 1])
    rest = rest.byteslice(size.length + 2..)
    return [body, rest.byteslice(2..).to_s] if size.hex.zero?

    body << rest.byteslice(0, size.hex)
    rest = rest.byteslice(size.hex + 2..).to_s
  end
  [body << ' (cut)', rest]
end

# Takes the first response off raw: [status, body, the bytes after it]
def split(raw)
  head, rest = raw.split("\r\n\r\n", 2)
  return ['none', '', raw] if rest.nil?

  length = head[/^content-length: (\d+)/i, 1]
  body, rest =
    if head =~ /^transfer-encoding: chunked/i
      dechunk(rest)
    elsif length
      [rest.byteslice(0, length.to_i), rest.byteslice(length.to_i..).to_s]
    else
      [rest, '']
    end
  body = 'a page' if body =~ %r{\A<html>.*</html>\r\n( *|<!--.*-->\r\n)*\z}m
  [head.split("\r\n")[0].sub('HTTP/1.1 ', ''), body.strip, rest]
end

def exchange(port, path)
  raw = +''.b
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + LIMIT
  ended =
    begin
      Socket.tcp('127.0.0.1', port, connect_timeout: LIMIT) do |sock|
        sock.write("GET #{path} HTTP/1.1\r\nHost: #{HOST}\r\n\r\n" \
                   "GET #{NEXT} HTTP/1.1\r\nHost: #{HOST}\r\nConnection: close\r\n\r\n")
        loop do
          remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
          break 'TIMEOUT' if remaining <= 0
          break 'TIMEOUT' unless IO.select([sock], nil, nil, remaining)

          chunk = sock.read_nonblock(65_536, exception: false)
          break 'EOF' if chunk.nil?

          raw << chunk unless chunk == :wait_readable
        end
      end
    rescue Errno::ECONNRESET, Errno::EPIPE
      'RESET'
    end
  first = split(raw)
  second = split(first.pop)
  (first + second + [ended]).join('|')
end

ARGV.map { |arg| Thread.new { [arg, exchange(*arg.split('/', 2).then { |port, path| [Integer(port), "/#{path}"] })] } }
    .each { |thread| puts thread.value.join("\t") }

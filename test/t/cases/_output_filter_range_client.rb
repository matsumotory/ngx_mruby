#!/usr/bin/env ruby
# Client and upstream for test/t/cases/output_filter_range.rb (CRuby).
#
# Usage: ruby test/t/cases/_output_filter_range_client.rb PIECE...
#
# It connects to nginx on 18300, sends the pieces, each decoded from hex, with
# DELAY seconds between two of them, reads until nginx closes the connection or
# LIMIT seconds pass, and prints "STATUS:HEX": how the connection ended (EOF,
# RESET or TIMEOUT) and everything that the client received, encoded as hex.
#
# In the meantime, 18319 is a server of the FastCGI, uwsgi and SCGI protocols
# in this process. The body of its response has the names of NAMES that the
# request has as parameters.

require 'socket'

LIMIT = 30
DELAY = 0.3
NAMES = %w[HTTP_RANGE HTTP_IF_RANGE HTTP_X_FIRST HTTP_X_LAST].freeze

# the end of the parameters, or of the request: an empty record of the type
# STDIN for FastCGI, the comma after the parameters for SCGI
def request(sock)
  data = ''.b
  loop do
    data << sock.readpartial(65_536)
    case data.getbyte(0)
    when 1 then return data if data.end_with?("\x01\x05\0\x01\0\0\0\0".b)
    when 0 then return data if data.bytesize >= 4 && data.bytesize >= 4 + data[1, 2].unpack1('v')
    else return data if data.end_with?("\0,".b)
    end
  end
end

# "RANGE" is also the end of "IF_RANGE": a name has the prefix HTTP_
def answer(sock)
  data = request(sock)
  body = NAMES.select { |name| data.include?(name) }.join(' ')
  out = "Content-Type: text/plain\r\nContent-Length: #{body.bytesize}\r\n\r\n#{body}"
  if data.getbyte(0) == 1
    out = [1, 6, 1, out.bytesize, 0, 0].pack('CCnnCC') + out + [1, 6, 1, 0, 0, 0].pack('CCnnCC') +
          [1, 3, 1, 8, 0, 0].pack('CCnnCC') + "\0" * 8
  end
  sock.write(out)
rescue IOError, SystemCallError
  nil
ensure
  sock.close
end

upstream = TCPServer.new('127.0.0.1', 18319)
Thread.new { loop { Thread.new(upstream.accept) { |sock| answer(sock) } } }

received = ''.b
deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + LIMIT
status =
  begin
    Socket.tcp('127.0.0.1', 18300, connect_timeout: LIMIT) do |sock|
      sock.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
      ARGV.each_with_index do |hex, i|
        sleep DELAY if i > 0
        sock.write([hex].pack('H*'))
      end
      loop do
        remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        break 'TIMEOUT' if remaining <= 0 || !IO.select([sock], nil, nil, remaining)

        chunk = sock.read_nonblock(65_536, exception: false)
        break 'EOF' if chunk.nil?

        received << chunk unless chunk == :wait_readable
      end
    end
  rescue Errno::ECONNRESET
    'RESET'
  end

puts "#{status}:#{received.unpack1('H*')}"

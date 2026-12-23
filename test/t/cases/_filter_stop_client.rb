#!/usr/bin/env ruby
# Client and FastCGI server for test/t/cases/filter_stop.rb (CRuby).
#
# Usage: ruby test/t/cases/_filter_stop_client.rb HEX_PAYLOAD
#
# It starts a FastCGI server on 127.0.0.1:18308 in this process, sends the
# payload, decoded from hex, to nginx on 18305, reads until nginx closes the
# connection or LIMIT seconds pass, and prints "STATUS:HEX": how the
# connection ended (EOF, RESET, REFUSED or TIMEOUT) and everything the client
# received, encoded as hex.
#
# The FastCGI server answers every request with the body "origin" and the
# header X-Origin.

require 'socket'

LIMIT = 60
PORT = 18305
FASTCGI_PORT = 18308

# The types of the FastCGI records that it reads and writes
END_REQUEST = 3
STDIN_RECORD = 5
STDOUT_RECORD = 6

def record(type, id, content)
  [1, type, id, content.bytesize, 0, 0].pack('CCnnCC') + content
end

def answer(sock)
  loop do
    _version, type, id, length, padding = sock.read(8).unpack('CCnnC')
    sock.read(length + padding) if length + padding > 0
    next unless type == STDIN_RECORD && length == 0

    out = "Content-Type: text/plain\r\nContent-Length: 6\r\nX-Origin: yes\r\n\r\norigin"
    sock.write(record(STDOUT_RECORD, id, out), record(STDOUT_RECORD, id, ''), record(END_REQUEST, id, "\0" * 8))
    return
  end
rescue IOError, SystemCallError
  nil
ensure
  sock.close
end

server = TCPServer.new('127.0.0.1', FASTCGI_PORT)
Thread.new { loop { Thread.new(server.accept) { |sock| answer(sock) } } }

payload = [ARGV.fetch(0)].pack('H*')
received = ''.b
deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + LIMIT
status =
  begin
    Socket.tcp('127.0.0.1', PORT, connect_timeout: LIMIT) do |sock|
      sock.write(payload)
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
  rescue Errno::ECONNREFUSED
    'REFUSED'
  end

puts "#{status}:#{received.unpack1('H*')}"

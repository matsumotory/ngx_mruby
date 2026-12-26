#!/usr/bin/env ruby
# Raw TCP client for test/t/cases/stream.rb and test/t/cases/request_api.rb.
# It runs with CRuby, like test/t/issue-268-test.rb, so that the raw socket
# handling of the cases stays in one place with the other helpers.
#
# Usage: ruby test/t/cases/_tcp_client.rb PORT [HEX_PAYLOAD [HEX_LATER [response]]]
#
# The client connects to 127.0.0.1:PORT, writes the payload decoded from hex,
# writes HEX_LATER decoded from hex 0.3 seconds later if it is given, or, with
# the word response after it, when the first bytes of the response have arrived,
# and reads until the server closes the connection or LIMIT seconds pass. It
# prints "STATUS:HEX". STATUS is EOF, RESET, REFUSED or TIMEOUT, and HEX is
# everything the client received, encoded as hex so that the caller can
# compare the exact bytes. The cases expect EOF, so the limit only bounds a
# run that already fails. LIMIT is NGINX_HEATTIME, the upper bound of the
# waits of test.sh, or 60: a request that computes for a long time
# (number_strings.rb) can need more than that under valgrind, and the cell of
# CI that runs nginx under valgrind raises it.

require 'socket'

LIMIT = Float(ENV['NGINX_HEATTIME'] || 60)

port = Integer(ARGV[0])
payload = [ARGV[1] || ''].pack('H*')
later = ARGV[2] && [ARGV[2]].pack('H*')
after_response = ARGV[3] == 'response'
received = ''.b
deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + LIMIT

status =
  begin
    Socket.tcp('127.0.0.1', port, connect_timeout: LIMIT) do |sock|
      sock.write(payload) unless payload.empty?
      if later && !after_response
        sleep 0.3
        sock.write(later)
        later = nil
      end
      loop do
        remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        break 'TIMEOUT' if remaining <= 0
        break 'TIMEOUT' unless IO.select([sock], nil, nil, remaining)

        chunk = sock.read_nonblock(4096, exception: false)
        break 'EOF' if chunk.nil?
        next if chunk == :wait_readable

        received << chunk
        if later
          sock.write(later)
          later = nil
        end
      end
    end
  rescue Errno::ECONNRESET
    'RESET'
  rescue Errno::ECONNREFUSED
    'REFUSED'
  end

print "#{status}:#{received.unpack1('H*')}"

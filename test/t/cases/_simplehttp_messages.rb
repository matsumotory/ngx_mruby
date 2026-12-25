#!/usr/bin/env ruby
# The client and the server of test/t/cases/simplehttp_messages.rb. It runs
# with CRuby, so that one process has the bytes that the server got while it
# sends the requests to nginx.
#
# Usage: ruby test/t/cases/_simplehttp_messages.rb
#
# The server on 127.0.0.1:18397 keeps the bytes of each connection up to the
# end of the request, answers with the entry of RESPONSES for the path, or with
# "ok", and closes the connection. For each check
# there is a GET to 127.0.0.1:18396
# (test/conf/conf.d/160-simplehttp-messages.conf), and one line on the
# standard output: "CHECK=" and an Array, as Ruby writes it, of the status and
# the body of the answer, and of the requests that the server got, which are
# left out for the checks of the responses.

require 'socket'

LIMIT = 30 # seconds for each step; it only bounds a run that already fails

REQUESTS = {
  'path' => '/path/a/b?c=d',
  'path_crlf' => '/path/a%20HTTP/1.0%0D%0AX-Added:%201%0D%0AX-Rest:',
  'path_cr' => '/path/a%0Db',
  'path_lf' => '/path/a%0Ab',
  'path_nul' => '/path/aNULb',
  'method_crlf' => '/method/GET%0D%0AX-Added:%201',
  'header_name_crlf' => '/header-name/X-Name:%201%0D%0AX-Added',
  'header_value' => '/header-value/bob:%20%22a%22',
  'header_value_crlf' => '/header-value/bob%0D%0AX-Added:%201',
  'header_value_cr' => '/header-value/bob%0Db',
  'header_value_lf' => '/header-value/bob%0AX-Added:%201',
  'header_value_nul' => '/header-value/bobNULb',
  'url_header' => '/url-header/bob',
  'url_header_crlf' => '/url-header/bob%0D%0AX-Added:%201',
  'post' => '/post/a%0D%0AbNULc',
  'url_post' => '/url-post/a%0D%0AbNULc',
  'same_headers' => '/same-headers/bob',
  'response' => '/response/plain',
  'response_names' => '/response/names',
  'response_blank' => '/response/blank',
  'response_no_name' => '/response/no-name'
}.freeze

RESPONSES = {
  '/names' => "HTTP/1.0 200 OK\r\nCode: 500\r\nBody: x\r\nStatus: s\r\nHeader: h\r\nCode: 501\r\nX-Server: a\r\n" \
              "X-Server: b\r\n\r\nok",
  '/blank' => "\r\n\r\nok",
  '/no-name' => "HTTP/1.0 200 OK\r\n: \r\n: value\r\nX-Empty: \r\nX-Server: stand-in\r\n\r\nok"
}.freeze

def within(seconds)
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
  -> { deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC) }
end

# Reads from sock until the block is true for the bytes so far, or the end
def read_until(sock)
  left = within(LIMIT)
  data = ''.b
  until yield data
    break if left.call <= 0 || !IO.select([sock], nil, nil, left.call)

    part = sock.read_nonblock(65_536, exception: false)
    break if part.nil?

    data << part unless part == :wait_readable
  end
  data
end

requests = Queue.new
server = TCPServer.new('127.0.0.1', 18_397)
Thread.new do
  loop do
    sock = server.accept
    request = read_until(sock) do |data|
      head, body = data.split("\r\n\r\n", 2)
      body && body.bytesize >= head[/^content-length: *(\d+)/i, 1].to_i
    end
    requests << request
    sock.write(RESPONSES[request.split(' ')[1]] || "HTTP/1.0 200 OK\r\nX-Server: stand-in\r\n\r\nok")
    sock.close
  end
end

REQUESTS.each do |check, path|
  sock = Socket.tcp('127.0.0.1', 18_396, connect_timeout: LIMIT)
  sock.write("GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
  answer = read_until(sock) { false }
  sock.close
  head, body = answer.split("\r\n\r\n", 2)
  got = []
  got << requests.pop until requests.empty?
  got = [] if check.start_with?('response')
  puts "#{check}=#{[head.to_s.split(' ')[1], body, got].inspect}"
end

#!/usr/bin/env ruby
# Runs an nginx of its own (test/t/cases/_private_nginx.rb) whose handlers wait
# in Nginx::Async::HTTP.sub_request and let the request go on to an upstream. The
# client closes the connection when the upstream has the request, and the upstream
# answers 200 ms later. For handlers that write the response themselves, the client
# reads the start of it and closes its sending side. It runs with CRuby, like the other
# helpers in this directory, for test/t/cases/async_client_leaves.rb.
#
# Usage: ruby test/t/cases/_async_client_leaves.rb
#
# Ports: 18370 for nginx and 18371 for the upstream.
#
# The script prints one line "KEY=VALUE" for each request, KEY from LOCATIONS and
# RESPONSES below, and the lines that private_nginx describes. VALUE has $status in the
# access log, or "no line" when nginx still has the request after WAIT seconds, and, for
# LOCATIONS, what the upstream saw: "answered", or "closed" when nginx had closed the
# connection before the answer.

require 'timeout'
require_relative '_private_nginx'

WAIT = 10

$requests = Queue.new
$answers = Queue.new
upstream = TCPServer.new('127.0.0.1', 18371)
Thread.new do
  loop do
    Thread.new(upstream.accept) do |sock|
      head = ''.b
      head << sock.readpartial(4096) until head.include?("\r\n\r\n")
      $requests << true
      if IO.select([sock], nil, nil, 0.2)
        $answers << 'closed'
      else
        sock.write("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 8\r\n\r\nupstream")
        $answers << 'answered'
      end
      sock.close
    end
  end
end

SUB_REQUEST = 'Nginx::Async::HTTP.sub_request "/check"'.freeze
WAITS = "#{SUB_REQUEST}; Nginx.return Nginx::DECLINED".freeze
UPSTREAM = 'proxy_pass http://127.0.0.1:18371/;'.freeze
IGNORES = "proxy_ignore_client_abort on; #{UPSTREAM}".freeze
# the wait does not begin, and the handler sleeps after it
RAISES = "begin; \"x\".gsub(/x/) { #{SUB_REQUEST}; \"y\" }; rescue FiberError; end; " \
         'Nginx::Async.sleep 10; Nginx.return Nginx::DECLINED'.freeze

LOCATIONS = {
  'none' => IGNORES,
  'rewrite' => "mruby_rewrite_handler_code '#{WAITS}'; #{IGNORES}",
  'access' => "mruby_access_handler_code '#{WAITS}'; #{IGNORES}",
  'raises' => "mruby_rewrite_handler_code '#{RAISES}'; #{IGNORES}",
  'status' => "mruby_rewrite_handler_code '#{SUB_REQUEST}; Nginx.return Nginx::HTTP_FORBIDDEN'; error_page 403 = @upstream;",
  'content_status' => "mruby_content_handler_code '#{SUB_REQUEST}; Nginx.return Nginx::HTTP_FORBIDDEN'; " \
                      'error_page 403 = @upstream;',
  'redirect' => "mruby_rewrite_handler_code '#{SUB_REQUEST}; Nginx.redirect \"/none\"';",
  'store' => "mruby_rewrite_handler_code '#{WAITS}'; proxy_store stored; #{UPSTREAM}",
  'post_action' => 'return 200 "ok"; post_action /after;',
  # nginx ends this request with the connection of the client
  'aborts' => "mruby_rewrite_handler_code '#{WAITS}'; #{UPSTREAM}"
}.freeze

# More than the buffers of the sockets hold. nginx sends the rest when the client reads on,
# for send_timeout (60 seconds) at most.
OUTPUT = 'Nginx.rputs "x" * 9000000'.freeze
RESPONSES = {
  'content_output' => "mruby_content_handler_code '#{OUTPUT}';",
  'content_waits_output' => "mruby_content_handler_code '#{SUB_REQUEST}; #{OUTPUT}';",
  'rewrite_waits_output' => "mruby_rewrite_handler_code '#{SUB_REQUEST}; #{OUTPUT}';"
}.freeze

# The request in HTTP/2, after the preface of the connection and an empty SETTINGS
# frame: 2 is the index of the name :method, 4 of :path and 1 of :authority, and 0x86 is
# ":scheme: http".
def http2(path)
  fields = "\x02\x03GET\x04#{path.size.chr}#{path}\x86\x01\x09localhost".b
  "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".b + [0, 4, 0, 0].pack('Cx2CCN') + [0, fields.size, 1, 5, 1].pack('CnCCN') + fields
end

def access_log(nginx, path)
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + WAIT
  until Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
    line = File.foreach(File.join(nginx.dir, 'logs', 'requests.log')).find { |l| l.start_with?("#{path} ") }
    return line.split.last if line

    sleep 0.05
  end
  'no line'
end

private_nginx('async_client_leaves', <<~CONF) do |nginx, result|
  http {
      default_type text/plain;
      log_format requests '$request_uri $status';
      access_log logs/requests.log requests;
      server {
          listen 127.0.0.1:18370;
          http2 on;
          location = /check { return 200 "ok"; }
          location = /after { mruby_rewrite_handler_code '#{WAITS}'; #{UPSTREAM} }
          location @upstream { rewrite ^ / break; proxy_ignore_client_abort on; proxy_pass http://127.0.0.1:18371; }

  #{LOCATIONS.merge(RESPONSES).map { |name, text| "        location = /#{name} { #{text} }" }.join("\n")}
      }
      server {
          listen 127.0.0.1:18370;
          server_name server;
          mruby_server_rewrite_handler_code '
            #{SUB_REQUEST} unless Nginx::Request.new.sub_request?
            Nginx.return Nginx::DECLINED
          ';
          location = /check { return 200 "ok"; }
          location = /server_rewrite { #{IGNORES} }
      }
  }
CONF
  leave = lambda do |key, path, request|
    sock = nginx.tcp(18370)
    sock.write(request)
    Timeout.timeout(WAIT) { $requests.pop }
    sock.close
    answer = Timeout.timeout(WAIT) { $answers.pop }
    result[key] = "#{access_log(nginx, path)} #{answer}"
  end
  LOCATIONS.each_key { |name| leave.call(name, "/#{name}", "GET /#{name} HTTP/1.1\r\nHost: localhost\r\n\r\n") }
  leave.call('server_rewrite', '/server_rewrite', "GET /server_rewrite HTTP/1.1\r\nHost: server\r\n\r\n")
  leave.call('http2_rewrite', '/rewrite?2', http2('/rewrite?2'))
  leave.call('http2_post_action', '/post_action?2', http2('/post_action?2'))
  RESPONSES.each_key do |name|
    sock = nginx.tcp(18370)
    sock.setsockopt(:SOCKET, :RCVBUF, 4096)
    sock.write("GET /#{name} HTTP/1.1\r\nHost: localhost\r\n\r\n")
    Timeout.timeout(WAIT) { sock.readpartial(1) }
    sock.close_write
    result[name] = access_log(nginx, "/#{name}")
    sock.close
  end
end

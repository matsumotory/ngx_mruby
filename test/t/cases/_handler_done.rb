#!/usr/bin/env ruby
# Runs an nginx of its own (test/t/cases/_private_nginx.rb) with handlers that end
# with Nginx::DONE, without a wait and after Nginx::Async.sleep and subrequests, and
# sends one request to each. It runs with CRuby, like the other helpers in this
# directory, for test/t/cases/handler_done.rb.
#
# Usage: ruby test/t/cases/_handler_done.rb
#
# Port: 18370.
#
# The script prints one line "HANDLER WAIT=VALUE" for each handler and wait, and the
# lines that private_nginx describes. VALUE is what the client gets within a second:
# "closed" when nginx closes the connection without a response, "waiting" when it
# sends nothing and keeps the connection, or the first line of a response. The lines
# "subrequest NAME=VALUE" are for a subrequest whose handler ends so after a
# subrequest of its own, with the first line of each response to the request that
# made it and to the next one of the connection. "next" is the first line of the
# response to a request after all of these, and "alerts" the number of alerts in the
# error log.

require_relative '_private_nginx'

SLEEP = 'Nginx::Async.sleep 10; '.freeze
SUB_REQUEST = 'Nginx::Async::HTTP.sub_request "/sub"; '.freeze
WAITS = {
  'none' => '',
  'sleep' => SLEEP,
  'sub_request' => SUB_REQUEST,
  'sleep_sub_request' => SLEEP + SUB_REQUEST
}.freeze
HANDLERS = %w[post_read server_rewrite rewrite access set content].freeze

# nginx does not wait for an mruby_set handler that has not slept, and a content
# handler that has slept makes no subrequest.
PAIRS = HANDLERS.product(WAITS.keys).reject do |handler, wait|
  (handler == 'set' && !wait.start_with?('sleep')) || (handler == 'content' && wait == 'sleep_sub_request')
end

# The requests that make a subrequest for /in.
SUBREQUESTS = {
  'include' => "ssi on; ssi_types *; mruby_content_handler_code 'Nginx.rputs %([<!--#include virtual=\"/in\" -->])';",
  'mirror' => "mirror /in; mruby_content_handler_code 'Nginx.rputs \"text\"';",
  'auth_request' => "auth_request /in; mruby_content_handler_code 'Nginx.rputs \"text\"';"
}.freeze

def name(handler, wait)
  "#{handler}.#{wait}".tr('_', '-')
end

def server(handler, wait)
  code = "#{WAITS.fetch(wait)}Nginx.return Nginx::DONE"
  in_server = "if Nginx::Request.new.uri == \"/t\"; #{code}; else; Nginx.return Nginx::DECLINED; end"
  answer = %q(mruby_content_handler_code 'Nginx.rputs "location"';)
  body = case handler
         when 'post_read', 'server_rewrite' then "mruby_#{handler}_handler_code '#{in_server}'; location = /t { #{answer} }"
         when 'set' then "location = /t { mruby_set_code $value '#{code}'; #{answer} }"
         when 'content' then "location = /t { mruby_content_handler_code '#{code}'; }"
         else "location = /t { mruby_#{handler}_handler_code '#{code}'; #{answer} }"
         end
  <<~CONF
    server {
        listen 127.0.0.1:18370;
        server_name #{name(handler, wait)};
        #{body}
        location = /sub { mruby_content_handler_code 'Nginx.rputs "sub"'; }
        location = /next { mruby_content_handler_code 'Nginx.rputs "next"'; }
    }
  CONF
end

MORE = <<~CONF.freeze
  server {
      listen 127.0.0.1:18370;
      server_name subrequests;
      #{SUBREQUESTS.map { |path, code| "location = /#{path} { #{code} }" }.join("\n")}
      location = /in {
          mruby_rewrite_handler_code '#{SUB_REQUEST}Nginx.return Nginx::DONE';
          mruby_content_handler_code 'Nginx.rputs "in"';
      }
      location = /sub { mruby_content_handler_code 'Nginx.rputs "sub"'; }
      location = /next { mruby_content_handler_code 'Nginx.rputs "next"'; }
  }
CONF

# The first line that nginx sends for the path within the limit.
def answer(host, path, limit)
  sock = Socket.tcp('127.0.0.1', 18370, connect_timeout: PrivateNginx::LIMIT)
  sock.write("GET #{path} HTTP/1.1\r\nHost: #{host}\r\n\r\n")
  return 'waiting' unless IO.select([sock], nil, nil, limit)

  sock.gets&.chomp || 'closed'
rescue Errno::ECONNRESET, Errno::ECONNREFUSED, Errno::EPIPE => e
  e.class.to_s
ensure
  sock&.close
end

# The first lines of the responses to the path and to /next on one connection.
def answers(nginx, host, path)
  data = nginx.exchange(nginx.tcp(18370), "GET #{path} HTTP/1.1\r\nHost: #{host}\r\n\r\n" \
                                          "GET /next HTTP/1.1\r\nHost: #{host}\r\nConnection: close\r\n\r\n")
  data.scan(%r{HTTP/1\.1 (\d+)}).join(', ')
rescue StandardError => e
  e.class.to_s
end

blocks = <<~CONF
  http {
      server_names_hash_bucket_size 128;
      #{PAIRS.map { |pair| server(*pair) }.join}
      #{MORE}
  }
CONF

private_nginx('handler_done', blocks) do |nginx, result|
  PAIRS.map do |handler, wait|
    Thread.new do
      # a handler that keeps the request sends nothing for as long as the client waits
      limit = handler == 'content' ? PrivateNginx::LIMIT : 1
      result["#{handler} #{wait}"] = answer(name(handler, wait), '/t', limit)
    end
  end.each(&:join)
  SUBREQUESTS.each_key { |path| result["subrequest #{path}"] = answers(nginx, 'subrequests', "/#{path}") }
  result['next'] = answer(name('rewrite', 'none'), '/next', PrivateNginx::LIMIT)
  result['alerts'] = nginx.logged(/\[alert\]/).size
end

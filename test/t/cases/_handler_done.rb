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
# "subrequest NAME=VALUE" are for a subrequest whose handler ends so, and "set
# NAME=VALUE" for a location in which an mruby_set handler still waits for a
# subrequest at that time: VALUE is the status and the text of each response, to that
# request and to the next one of the connection, with " later" after NAME when the rest
# of the body of the request comes while the handlers wait. "next" is the first line of the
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

# The requests that make a subrequest.
SUBREQUESTS = {
  'include' => "ssi on; ssi_types *; mruby_content_handler_code 'Nginx.rputs %([<!--#include virtual=\"IN\" -->])';",
  'mirror' => "mirror IN; mruby_content_handler_code 'Nginx.rputs \"text\"';",
  'auth_request' => "auth_request IN; mruby_content_handler_code 'Nginx.rputs \"text\"';",
  'sub_request' => "mruby_content_handler_code 'Nginx::Async::HTTP.sub_request \"IN\"; Nginx.rputs \"text\"';"
}.freeze

# The locations of these subrequests: a rewrite handler that has made a subrequest of
# its own, and a content handler with each wait.
SUBREQUEST_HANDLERS = {
  'rewrite_sub_request' => "mruby_rewrite_handler_code '#{SUB_REQUEST}Nginx.return Nginx::DONE'; " \
                           "mruby_content_handler_code 'Nginx.rputs \"in\"';",
  **%w[none sleep sub_request].to_h do |wait|
    ["content_#{wait}", "mruby_content_handler_code '#{WAITS.fetch(wait)}Nginx.return Nginx::DONE';"]
  end
}.freeze

# What an mruby_set handler does after a subrequest that ends later than the content
# handler of its location, and the directives for that response.
SET_ENDS = {
  'nothing' => ['nil', ''],
  'text' => ['Nginx.rputs "set"', ''],
  'status' => ['Nginx.return 403', ''],
  'error_page' => ['Nginx.return 403', 'error_page 403 =200 /other;'],
  'redirect' => ['Nginx.return 201', %q(mruby_output_header_filter_code 'Nginx.redirect "/other"';)]
}.freeze
CONTENT_ENDS = {
  'none' => 'Nginx.return Nginx::DONE',
  'sleep' => "#{SLEEP}Nginx.return Nginx::DONE",
  'yield' => 'Fiber.yield'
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

def set_location(content, ending)
  code, directives = SET_ENDS.fetch(ending)
  <<~CONF
    location = /#{content}_#{ending} {
        mruby_set_code $value 'Nginx::Async::HTTP.sub_request "/slow"; #{code}';
        mruby_content_handler_code '#{CONTENT_ENDS.fetch(content)}';
        #{directives}
    }
  CONF
end

MORE = <<~CONF.freeze
  server {
      listen 127.0.0.1:18370;
      server_name more;
      #{SUBREQUESTS.keys.product(SUBREQUEST_HANDLERS.keys).map do |request, handler|
        "location = /#{request}_#{handler} { #{SUBREQUESTS.fetch(request).sub('IN', "/#{handler}")} }"
      end.join("\n")}
      #{SUBREQUEST_HANDLERS.map { |handler, code| "location = /#{handler} { #{code} }" }.join("\n")}
      #{CONTENT_ENDS.keys.product(SET_ENDS.keys).map { |pair| set_location(*pair) }.join}
      #{CONTENT_ENDS.keys.map { |c| "location = /#{c}_include { #{SUBREQUESTS['include'].sub('IN', "/#{c}_text")} }" }.join("\n")}
      location = /sub { mruby_content_handler_code 'Nginx.rputs "sub"'; }
      location = /slow { mruby_rewrite_handler_code 'Nginx::Async.sleep 100; Nginx.rputs "slow"'; }
      location = /other { mruby_content_handler_code 'Nginx.rputs "other"'; }
      location = /leaf { mruby_content_handler_code 'Nginx.rputs "leaf"'; }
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

# The status and the text of the responses to the path and to /next on one connection.
# The request for the path has a body, a complete request, which comes with the header,
# or, with later, in part while the handlers wait.
def answers(nginx, path, later: false)
  host = "Host: more\r\n"
  leaf = "GET /leaf HTTP/1.1\r\n#{host}\r\n"
  sock = nginx.tcp(18370)
  data = "POST #{path} HTTP/1.1\r\n#{host}Content-Length: #{leaf.bytesize}\r\n\r\n#{leaf}" \
         "GET /next HTTP/1.1\r\n#{host}Connection: close\r\n\r\n"
  if later
    sock.write(data.slice!(0, data.index(leaf) + 9))
    sleep 0.03
  end
  data = nginx.exchange(sock, data)
  data.split('HTTP/1.1 ').drop(1).map do |response|
    [response[0, 3], response.split("\r\n\r\n", 2)[1].to_s[/set|other|text|leaf|next/]].compact.join(' ')
  end.join(', ')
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
  SUBREQUESTS.keys.product(SUBREQUEST_HANDLERS.keys).map do |request, handler|
    Thread.new { result["subrequest #{request} #{handler}"] = answers(nginx, "/#{request}_#{handler}") }
  end.each(&:join)
  CONTENT_ENDS.keys.product([*SET_ENDS.keys, 'include'], [false, true]).map do |content, ending, later|
    key = "set #{content} #{ending}#{' later' if later}"
    Thread.new { result[key] = answers(nginx, "/#{content}_#{ending}", later: later) }
  end.each(&:join)
  result['next'] = answer(name('rewrite', 'none'), '/next', PrivateNginx::LIMIT)
  result['alerts'] = nginx.logged(/\[alert\]/).size
end

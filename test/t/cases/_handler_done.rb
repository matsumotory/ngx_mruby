#!/usr/bin/env ruby
# Runs an nginx of its own (test/t/cases/_private_nginx.rb) with handlers that end
# with Nginx::DONE, without a wait and after Nginx::Async.sleep and subrequests, or
# with a Fiber.yield of their own, and sends requests to them. It runs with CRuby,
# like the other helpers in this directory, for test/t/cases/handler_done.rb.
#
# Usage: ruby test/t/cases/_handler_done.rb
#
# Port: 18370.
#
# The script prints the lines that private_nginx describes, and
# - one line "phase HANDLER WAIT=VALUE" for each handler of a phase before the content
#   phase: VALUE is "waiting" when nginx sends nothing within a second and keeps the
#   connection, "closed" when it closes the connection, or the first line of a response;
# - one line "subrequest REQUEST END=VALUE" for each request that makes a subrequest,
#   and each end of the content handler of that subrequest;
# - one line "set SET END=VALUE" for a location with an mruby_set handler that waits
#   in Nginx::Async.sleep, and each end of its content handler;
# - one line "status HANDLER END=VALUE" for a handler that ends without a response
#   after it has made two subrequests that it does not wait for: while both run, or,
#   with "_waited" in END, after a wait in which both have ended;
# - one line "left NAME=VALUE" for a request that a handler or nginx answers after such
#   subrequests.
# In the last four, VALUE is the status and the text of each response, to that request
# and to the next one of the connection, with " later" after END when the rest of the
# body of the request comes while the handlers wait. "early" is the first line of a
# response to a request whose subrequest ends only after the client has read it. "next" is the first line of the
# response to a request after all of these, and "alerts" the number of alerts in the
# error log.

require_relative '_private_nginx'

SLEEP = 'Nginx::Async.sleep 10; '.freeze
SUB_REQUEST = 'Nginx::Async::HTTP.sub_request "/sub"; '.freeze
DONE = 'Nginx.return Nginx::DONE'.freeze
# The block runs inside a method written in C, so sub_request raises when it waits, and
# the code goes on while the subrequest still runs.
LEFT = 'begin; "x".gsub(/x/) { Nginx::Async::HTTP.sub_request "/slow"; "y" }; rescue FiberError; end; '.freeze

WAITS = {
  'none' => '',
  'sleep' => SLEEP,
  'sub_request' => SUB_REQUEST,
  'left' => LEFT,
  'two_left' => LEFT + LEFT,
  'two_left_sleep' => "#{LEFT * 2}Nginx::Async.sleep 150; "
}.freeze
PHASES = %w[post_read server_rewrite rewrite access].freeze

# How a content handler ends.
ENDS = {
  **WAITS.transform_values { |wait| wait + DONE },
  'text' => "Nginx.rputs \"dropped\"; #{DONE}",
  'yield' => 'Fiber.yield',
  'sleep_yield' => "#{SLEEP}Fiber.yield"
}.freeze

# The other ends without a response, after two subrequests that the handler does not
# wait for. The sleep of the last ones is longer than the subrequests.
STATUSES = {
  'rewrite 202' => 'Nginx.return 202',
  'access 202' => 'Nginx.return 202',
  'content AGAIN' => 'Nginx.return Nginx::AGAIN'
}.freeze
WAITED = {
  **STATUSES,
  'rewrite AGAIN' => 'Nginx.return Nginx::AGAIN',
  'content DONE' => DONE,
  'content yield' => 'Fiber.yield'
}.to_h { |key, code| ["#{key}_waited", "Nginx::Async.sleep 150; #{code}"] }.freeze

# What answers after subrequests that the handler does not wait for: the directives of
# the location. The requests whose name starts with head_ are HEAD requests.
CONTENT = ->(code) { "mruby_content_handler_code '#{LEFT * 2}#{code}';" }
AFTER = ->(path) { "post_action #{path}; mruby_content_handler_code 'Nginx.rputs \"text\"';" }
LEFTS = {
  'text' => CONTENT['Nginx.rputs "text"'],
  '204' => CONTENT['Nginx.return 204'],
  '304' => CONTENT['Nginx.return 304'],
  '403' => CONTENT['Nginx.return 403'],
  'head_text' => CONTENT['Nginx.rputs "text"'],
  'head_403' => CONTENT['Nginx.return 403'],
  'post_action_nothing' => AFTER['/left_nothing'],
  'post_action_text' => AFTER['/left_text'],
  'post_action_202' => AFTER['/left_202'],
  'post_action_AGAIN' => AFTER['/left_AGAIN'],
  'post_action_444' => AFTER['/left_444'],
  'proxy_pass' => "mruby_rewrite_handler_code '#{LEFT}Nginx.return Nginx::DECLINED'; " \
                  'proxy_set_header Host $host; proxy_pass http://127.0.0.1:18370/leaf;'
}.freeze
# the locations of the post_action
LEFT_LOCATIONS = {
  'nothing' => CONTENT['nil'],
  '202' => CONTENT['Nginx.return 202'],
  'AGAIN' => CONTENT['Nginx.return Nginx::AGAIN'],
  '444' => CONTENT['Nginx.return 444']
}.freeze

# The requests that make a subrequest for IN.
SUBREQUESTS = {
  'mirror' => "mirror IN; mruby_content_handler_code 'Nginx.rputs \"text\"';",
  'post_action' => "post_action IN; mruby_content_handler_code 'Nginx.rputs \"text\"';",
  'include' => "ssi on; ssi_types *; mruby_content_handler_code 'Nginx.rputs %(<!--#include virtual=\"IN\" -->text)';",
  'auth_request' => "auth_request IN; mruby_content_handler_code 'Nginx.rputs \"text\"';",
  'sub_request' => "mruby_content_handler_code 'Nginx::Async::HTTP.sub_request \"IN\"; Nginx.rputs \"text\"';"
}.freeze

# What an mruby_set handler does. nginx waits for its sleep, and it makes no subrequest:
# sub_request raises, and the request would get 500 without the rescue.
SETS = {
  'value' => "#{SLEEP}\"value\"",
  'status' => "#{SLEEP}Nginx.return 403",
  'sub_request' => "begin; #{SUB_REQUEST}rescue RuntimeError; end; \"value\""
}.freeze

def phase_server(handler, wait)
  code = WAITS.fetch(wait) + DONE
  answer = %q(mruby_content_handler_code 'Nginx.rputs "location"';)
  body = if %w[post_read server_rewrite].include?(handler)
           code = "if Nginx::Request.new.uri == \"/t\"; #{code}; else; Nginx.return Nginx::DECLINED; end"
           "mruby_#{handler}_handler_code '#{code}'; location = /t { #{answer} }"
         else
           "location = /t { mruby_#{handler}_handler_code '#{code}'; #{answer} }"
         end
  <<~CONF
    server {
        listen 127.0.0.1:18370;
        server_name #{"#{handler}.#{wait}".tr('_', '-')};
        #{body}
        location = /sub { mruby_content_handler_code 'Nginx.rputs "sub"'; }
        location = /next { mruby_content_handler_code 'Nginx.rputs "next"'; }
    }
  CONF
end

def location(path, directives)
  "location = /#{path} { #{directives} }"
end

LOCATIONS = [
  *ENDS.map { |ending, code| location("in_#{ending}", "mruby_content_handler_code '#{code}';") },
  *SUBREQUESTS.to_a.product(ENDS.keys).map do |(request, directives), ending|
    location("#{request}_#{ending}", directives.sub('IN', "/in_#{ending}"))
  end,
  *SETS.to_a.product(ENDS.to_a).map do |(set, set_code), (ending, code)|
    location("set_#{set}_#{ending}", "mruby_set_code $value '#{set_code}'; mruby_content_handler_code '#{code}';")
  end,
  *{ **STATUSES, **WAITED }.map do |key, code|
    handler, = key.split
    answer = %q(mruby_content_handler_code 'Nginx.rputs "location"';) unless handler == 'content'
    location("status_#{key.tr(' ', '_')}", "mruby_#{handler}_handler_code '#{LEFT * 2}#{code}'; #{answer}")
  end,
  *{ **LEFTS, **LEFT_LOCATIONS }.map { |name, directives| location("left_#{name}", directives) },
  location('early', "mruby_content_handler_code '#{LEFT.sub('/slow', '/gate')}Nginx.rputs \"early\"';"),
  location('gate', "mruby_content_handler_code 'Nginx::Async.sleep 10 until $gate_open';"),
  location('open', "mruby_content_handler_code '$gate_open = true; Nginx.rputs \"open\"';"),
  location('slow', "mruby_content_handler_code 'Nginx::Async.sleep 50; Nginx.rputs \"slow\"';"),
  *%w[sub leaf next].map { |path| location(path, "mruby_content_handler_code 'Nginx.rputs \"#{path}\"';") }
].freeze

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
def answers(nginx, path, later: false, method: 'POST')
  host = "Host: locations\r\n"
  leaf = "GET /leaf HTTP/1.1\r\n#{host}\r\n"
  sock = nginx.tcp(18370)
  data = "#{method} #{path} HTTP/1.1\r\n#{host}Content-Length: #{leaf.bytesize}\r\n\r\n#{leaf}" \
         "GET /next HTTP/1.1\r\n#{host}Connection: close\r\n\r\n"
  if later
    sock.write(data.slice!(0, data.index(leaf) + 9))
    sleep 0.03
  end
  # nil when nginx has closed the connection before the rest of the body
  data = nginx.exchange(sock, data).to_s
  data.split('HTTP/1.1 ').drop(1).map do |response|
    text = response.split("\r\n\r\n", 2)[1].to_s[/dropped|text|leaf|next/]
    [response[0, 3], text].compact.join(' ')
  end.join(', ')
rescue Errno::EPIPE
  '' # nginx has closed the connection
rescue StandardError => e
  "#{e.class}: #{e.message}"
end

blocks = <<~CONF
  http {
      server_names_hash_bucket_size 128;
      #{PHASES.product(WAITS.keys).map { |pair| phase_server(*pair) }.join}
      server {
          listen 127.0.0.1:18370;
          server_name locations;
          #{LOCATIONS.join("\n")}
      }
  }
CONF

private_nginx('handler_done', blocks) do |nginx, result|
  paths = SETS.keys.product(ENDS.keys).map { |set, ending| ["set #{set} #{ending}", "/set_#{set}_#{ending}"] } +
          [*STATUSES.keys, *WAITED.keys].map { |key| ["status #{key}", "/status_#{key.tr(' ', '_')}"] } +
          SUBREQUESTS.keys.product(ENDS.keys).map { |request, ending| ["subrequest #{request} #{ending}", "/#{request}_#{ending}"] } +
          LEFTS.keys.map { |name| ["left #{name}", "/left_#{name}"] }
  # the handlers that do not wait for a subrequest come last
  others, left = paths.partition { |key, _| key !~ /left|^status/ }
  [*others.each_slice(12), *left.each_slice(12)].each do |some|
    some.product([false, true]).map do |(key, path), later|
      method = path.start_with?('/left_head') ? 'HEAD' : 'POST'
      Thread.new { result["#{key}#{' later' if later}"] = answers(nginx, path, later: later, method: method) }
    end.each(&:join)
  end

  result['early'] = answer('locations', '/early', 5)
  result['open'] = answer('locations', '/open', PrivateNginx::LIMIT)

  # last, because nginx keeps the connections of these requests
  PHASES.product(WAITS.keys).map do |handler, wait|
    Thread.new { result["phase #{handler} #{wait}"] = answer("#{handler}.#{wait}".tr('_', '-'), '/t', 1) }
  end.each(&:join)

  result['next'] = answer('locations', '/next', PrivateNginx::LIMIT)
  result['alerts'] = nginx.logged(/\[alert\]/).size
end

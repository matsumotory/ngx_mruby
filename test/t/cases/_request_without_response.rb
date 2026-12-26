#!/usr/bin/env ruby
# Runs an nginx of its own (test/t/cases/_private_nginx.rb) and sends it requests
# on connections that a client keeps open: some for handlers that end without a
# response, and some for handlers that answer, or that leave the answer to nginx.
# It runs with CRuby, like the other helpers in this directory, for
# test/t/cases/request_without_response.rb.
#
# Usage: ruby test/t/cases/_request_without_response.rb
#
# Port: 18370, for HTTP/1.1 and HTTP/2.
#
# Every exchange has a connection of its own. The client sends a request, whose
# body is a complete request for /leaf, and then GET /next. The script prints one
# line "HANDLER END BODY=VALUE" for each, and the lines that private_nginx
# describes. VALUE is what the client gets, joined with ", ": the status and the
# body of each response, once for equal ones in a row, and "closed" when nginx
# closes the connection, or "open" when it is still open after the answer to GET
# /next. A response with "Connection: close" has "close" after its status. "leaf"
# is the number of requests for /leaf in the access log, and "second" the number
# of responses for which nginx had sent the header of another one.

require_relative '_private_nginx'

WAIT = 20 # seconds for the next part of a response

SLEEP = 'Nginx::Async.sleep 10; '.freeze
SUB_REQUEST = 'Nginx::Async::HTTP.sub_request "/sub"; '.freeze

# How the code of a handler begins and ends.
WAITS = {
  '' => '',
  'sleep_' => SLEEP,
  'sub_request_' => SUB_REQUEST,
  'sleep_sub_request_' => SLEEP + SUB_REQUEST,
  'sleep_sleep_' => SLEEP + SLEEP
}.freeze
ENDS = {
  'nothing' => 'nil',
  'ok' => 'Nginx.return Nginx::OK',
  '202' => 'Nginx.return 202',
  'text_202' => 'Nginx.rputs "text"; Nginx.return 202',
  'declined' => 'Nginx.return Nginx::DECLINED',
  '204' => 'Nginx.return 204',
  '403' => 'Nginx.return 403',
  'text' => 'Nginx.rputs "text"',
  'redirect' => 'Nginx.redirect "/other"',
  'raise' => 'raise "end"',
  'yield' => 'Fiber.yield'
}.freeze

HANDLERS = {
  'set' => ['location = /t', "mruby_set_code $value '%s';"],
  'post_read' => ['', "mruby_post_read_handler_code '%s';"],
  'server_rewrite' => ['', "mruby_server_rewrite_handler_code '%s';"],
  'rewrite' => ['location = /t', "mruby_rewrite_handler_code '%s';"],
  'access' => ['location = /t', "mruby_access_handler_code '%s';"],
  'content' => ['location = /t', "mruby_content_handler_code '%s';"]
}.freeze

# The locations that every server has.
OTHERS = <<~CONF.freeze
  location = /sub { mruby_content_handler_code 'Nginx.rputs "sub"'; }
  location = /other { mruby_content_handler_code 'Nginx.rputs "other"'; }
  location = /leaf { mruby_content_handler_code 'Nginx.rputs "leaf"'; }
  location = /next { mruby_content_handler_code 'Nginx.rputs "next"'; }
CONF
LAST = %q(mruby_content_handler_code 'Nginx.rputs "location"';).freeze

def handler_server(handler, wait, ending)
  context, directive = HANDLERS.fetch(handler)
  code = WAITS.fetch(wait) + ENDS.fetch(ending)
  last = handler == 'content' ? '' : LAST
  if context.empty?
    # the handler of the server also runs for the other requests
    code = "if Nginx::Request.new.uri == \"/t\"; #{code}; else; Nginx.return Nginx::DECLINED; end"
    body = "#{format(directive, code)}\nlocation = /t { #{last} }"
  else
    body = "#{context} { #{format(directive, code)} #{last} }"
  end
  <<~CONF
    server {
        listen 127.0.0.1:18370;
        server_name #{name(handler, wait, ending)};
        #{body}
        #{OTHERS}
    }
  CONF
end

def name(handler, wait, ending)
  "#{handler}.#{wait}#{ending}".tr('_', '-')
end

FAILED_SUB_REQUEST = <<~RUBY.freeze
  begin
    "x".gsub(/x/) { Nginx::Async::HTTP.sub_request "/sub"; "y" }
  rescue FiberError
  end
  Fiber.yield
RUBY

# Locations in which something else than the end of the handler counts as well.
MORE = <<~CONF.freeze
  server {
      listen 127.0.0.1:18370;
      server_name more;
      #{OTHERS}

      # nginx reads the body before the handler runs
      location = /read_body {
          mruby_enable_read_request_body on;
          mruby_rewrite_handler_code 'Nginx.return 202';
      }

      # the subrequest cannot wait in a block that C code calls, and the code waits
      # for nothing after it
      location = /failed_sub_request {
          mruby_rewrite_handler_code '#{FAILED_SUB_REQUEST}';
      }
      location = /failed_sub_request_in_content {
          mruby_content_handler_code '#{FAILED_SUB_REQUEST}';
      }

      location = /post_action {
          mruby_rewrite_handler_code 'Nginx.return 202';
          post_action /other;
      }
      location = /post_action_error {
          mruby_rewrite_handler_code 'Nginx.return Nginx::ERROR';
          post_action /other;
      }
      location = /post_action_after_text {
          mruby_rewrite_handler_code 'Nginx.rputs "text"';
          post_action /nothing;
      }
      location = /nothing { mruby_rewrite_handler_code 'nil'; }

      # an mruby_set handler, for which nginx does not wait, answers after the
      # access handler has ended
      location = /set_answers {
          mruby_set_code $value '
            Nginx::Async::HTTP.sub_request "/slow"
            Nginx.return 403
          ';
          mruby_access_handler_code 'Nginx.return 202';
          error_page 403 =200 /other;
      }
      location = /slow { mruby_rewrite_handler_code 'Nginx::Async.sleep 50; Nginx.rputs "slow"'; }

      # the target of the output filter answers
      location = /filter_redirect {
          mruby_output_header_filter_code 'Nginx.redirect "/other"';
          mruby_rewrite_handler_code 'Nginx.rputs "text"';
      }

      # a subrequest without a response does not end the response of the request
      location = /include {
          ssi on;
          ssi_types *;
          mruby_content_handler_code 'Nginx.rputs %([<!--#include virtual="/nothing" -->])';
      }
      location = /mirror {
          mirror /nothing;
          mruby_content_handler_code 'Nginx.rputs "text"';
      }
  }
CONF

# Locations with an output filter that redirects, in which a second handler ends
# the request before nginx has made the redirect: nginx does not wait for an
# mruby_set handler that waits for a subrequest, and the content handler answers
# in the meantime.
TO_OTHER = %q(mruby_output_header_filter_code 'Nginx.redirect "/other"';).freeze
SET_ENDS = {
  'text' => 'Nginx.rputs "set"',
  'text_202' => 'Nginx.rputs "set"; Nginx.return 202',
  '201' => 'Nginx.return 201',
  '204' => 'Nginx.return 204',
  '403' => 'Nginx.return 403',
  '404' => 'Nginx.return 404'
}.freeze
SECOND_ENDS = {
  **SET_ENDS.to_h { |ending, code| ["set_#{ending}", "mruby_set_code $value '#{SUB_REQUEST}#{code}'; #{LAST} #{TO_OTHER}"] },
  # the end of the second handler has no redirect of its own
  'one_redirect' => <<~CONF,
    mruby_set_code $value '#{SUB_REQUEST}Nginx.return 403';
    #{LAST}
    mruby_output_header_filter_code 'Nginx.redirect "/other" if Nginx::Request.new.headers_out["X-Set"].nil?
      Nginx::Request.new.headers_out["X-Set"] = "1"';
  CONF
  # the page of the second handler comes from a location without the filter
  'error_page' => <<~CONF,
    mruby_set_code $value '#{SUB_REQUEST}Nginx.return 403';
    #{LAST} #{TO_OTHER}
    error_page 403 =200 /page;
  CONF
  'body_filter' => <<~CONF,
    mruby_set_code $value '#{SUB_REQUEST}Nginx.return 403';
    #{LAST}
    mruby_output_body_filter_code 'Nginx.redirect "/other"';
  CONF
  'body_filter_page' => <<~CONF,
    mruby_set_code $value '#{SUB_REQUEST}Nginx.return 403';
    #{LAST}
    mruby_output_body_filter_code 'Nginx.redirect "/other"';
    error_page 403 =200 /page;
  CONF
  # two timers that expire together
  'two_sleeps' => <<~CONF
    mruby_set_code $value 'Nginx::Async.sleep 40; Nginx.return 403';
    mruby_set_code $value 'Nginx::Async.sleep 40; Nginx.return 404';
    #{LAST} #{TO_OTHER}
  CONF
}.freeze
REDIRECTS = <<~CONF.freeze
  server {
      listen 127.0.0.1:18370;
      server_name redirects;
      #{OTHERS}
      location = /page { mruby_content_handler_code 'Nginx.rputs "page"'; }
      #{SECOND_ENDS.map { |name, code| "location = /#{name} { #{code} }" }.join("\n")}
  }
CONF

class Exchange
  def initialize(host, path)
    @host = host
    @path = path
    @data = ''.b
  end

  # What the client sends: the body is a complete request.
  def parts(body)
    leaf = "GET /leaf HTTP/1.1\r\nHost: #{@host}\r\n\r\n"
    line = "#{body == 'none' ? 'GET' : 'POST'} #{@path} HTTP/1.1\r\nHost: #{@host}\r\n"
    length = "Content-Length: #{leaf.bytesize}\r\n\r\n"
    case body
    when 'none' then ["#{line}\r\n"]
    when 'length' then [line + length + leaf]
    when 'chunked' then ["#{line}Transfer-Encoding: chunked\r\n\r\n#{leaf.bytesize.to_s(16)}\r\n#{leaf}\r\n0\r\n\r\n"]
    when 'later' then [line + length, leaf]
    when 'halves' then [line + length + leaf[0, 9], leaf[9..]]
    when 'large' then ["#{line}Content-Length: #{leaf.bytesize * 4000}\r\n\r\n", leaf * 4000]
    end
  end

  def run(body)
    @sock = Socket.tcp('127.0.0.1', 18370, connect_timeout: WAIT)
    write(*parts(body), "GET /next HTTP/1.1\r\nHost: #{@host}\r\n\r\n")
    answers = []
    while (answer = response)
      answers << answer unless answer == answers.last
      return "#{answers.join(', ')}, open" if answer.end_with?(' next')
    end
    (answers << 'closed').join(', ')
  rescue RuntimeError => e
    [*answers, e.message].join(', ')
  ensure
    @sock&.close
  end

  private

  def write(*parts)
    parts.each_with_index do |part, i|
      sleep 0.03 if i.positive?
      @sock.write(part)
    end
  rescue Errno::EPIPE, Errno::ECONNRESET
    nil # nginx has closed the connection
  end

  # The next response on the connection, or nil at its end.
  def response
    read until @end || @data.include?("\r\n\r\n")
    return @data.empty? ? nil : "a part of a response #{@data.slice!(0..).inspect}" unless @data.include?("\r\n\r\n")

    head = @data.slice!(0, @data.index("\r\n\r\n") + 4)
    length = head[/^Content-Length: (\d+)/i, 1].to_i
    body = +''
    if head =~ /^Transfer-Encoding: chunked/i
      body << chunk.to_s until body.frozen? || @last_chunk
    else
      read until @end || @data.bytesize >= length
      body = @data.slice!(0, length)
    end
    [head[%r{\AHTTP/1\.1 (\d+)}, 1], ('close' if head =~ /^Connection: close/i), (body unless body.empty? || body.include?('<html>'))].compact.join(' ')
  end

  def chunk
    read until @end || @data.include?("\r\n")
    size = @data.slice!(0, @data.index("\r\n") + 2).to_i(16)
    read until @end || @data.bytesize >= size + 2
    @last_chunk = size.zero?
    @data.slice!(0, size + 2)[0, size]
  end

  def read
    raise 'no answer' unless IO.select([@sock], nil, nil, WAIT)

    part = @sock.read_nonblock(65_536, exception: false)
    @end = true if part.nil?
    @data << part if part.is_a?(String)
  rescue Errno::ECONNRESET
    @end = true
  end
end

# Two requests on one connection with HTTP/2.
def http2(host)
  form = '%{http_code} %{num_connects}\n'
  `curl -s -m #{WAIT} -o /dev/null --http2-prior-knowledge -w '#{form}' -H 'Host: #{host}' -d body http://127.0.0.1:18370/t --next -s -m #{WAIT} -o /dev/null --http2-prior-knowledge -w '#{form}' -H 'Host: #{host}' http://127.0.0.1:18370/next`
    .split("\n").join(', ')
end

names = HANDLERS.keys.product(WAITS.keys, ENDS.keys).reject { |_, wait, ending| ending == 'yield' && !wait.empty? }
# a direct Fiber.yield leaves the request of the other handlers as it is
names.reject! { |handler, _, ending| ending == 'yield' && handler != 'content' }
# an mruby_set handler that does not wait gives its value, and nginx goes on without
# one that waits for a subrequest; a content handler that has slept makes none
names.reject! do |handler, wait, _|
  (handler == 'set' && ['', 'sub_request_'].include?(wait)) || (handler == 'content' && wait == 'sleep_sub_request_')
end

blocks = <<~CONF
  http {
      http2 on;
      log_format uri '$uri $status';
      access_log logs/access.log uri;
      client_max_body_size 1m;
      lingering_timeout 1s;
      server_names_hash_bucket_size 128;
      #{names.map { |n| handler_server(*n) }.join}
      #{MORE}
      #{REDIRECTS}
  }
CONF

private_nginx('request_without_response', blocks) do |nginx, result|
  jobs = names.flat_map do |handler, wait, ending|
    # every form of the body for the first two ends, and one for the others
    bodies = %w[nothing 202 text].include?(ending) ? %w[none length chunked later halves large] : %w[length]
    bodies.map { |body| ["#{handler} #{wait}#{ending} #{body}", -> { Exchange.new(name(handler, wait, ending), '/t').run(body) }] }
  end
  %w[read_body failed_sub_request failed_sub_request_in_content post_action post_action_error post_action_after_text
     set_answers filter_redirect include mirror].each do |path|
    jobs << ["more #{path}", -> { Exchange.new('more', "/#{path}").run('length') }]
  end
  SECOND_ENDS.each_key do |path|
    %w[none length later large].each do |body|
      jobs << ["redirects #{path} #{body}", -> { Exchange.new('redirects', "/#{path}").run(body) }]
    end
  end
  [%w[rewrite 202], %w[rewrite sleep_nothing], %w[rewrite text]].each do |handler, ending|
    jobs << ["http2 #{handler} #{ending}", -> { http2("#{handler}.#{ending}".tr('_', '-')) }]
  end

  queue = Queue.new
  jobs.each { |job| queue << job }
  queue.close
  Array.new(8) do
    Thread.new do
      while (key, exchange = queue.pop)
        result[key] = exchange.call
      end
    end
  end.each(&:join)

  log = File.join(nginx.dir, 'logs', 'access.log')
  result['leaf'] = File.readlines(log).count { |line| line.start_with?('/leaf ') }
  result['second'] = nginx.logged(/header already sent/).size
end

#!/usr/bin/env ruby
# Runs an nginx of its own (test/t/cases/_private_nginx.rb) whose handlers wait
# in Nginx::Async::HTTP.sub_request and let the request go on, and prints what a
# client with one connection gets: for a request, and for the next one on the
# same connection. It runs with CRuby, like the other helpers in this directory,
# for test/t/cases/async_next_request.rb, and with "set", for the locations in
# which an mruby_set handler and a later handler wait in turn, for
# test/t/cases/async_next_request_set.rb.
#
# Usage: ruby test/t/cases/_async_next_request.rb [set]
#
# Ports: 18370 for nginx and 18371 for the upstream.
#
# The subrequest ends at once in the servers whose name starts with "fast", and
# takes 50 ms in those with "slow". Each exchange runs in a thread and on a
# connection of its own, so that one that gets no answer does not hold the
# others up. With "set", the subrequest of one of the two handlers takes 100 ms
# longer, so that it ends after the other one.
#
# The script prints one line "KEY=VALUE" for each exchange, KEY with "fast_" or
# "slow_" in front, and the lines that private_nginx describes. VALUE has a part
# for each request, joined with ", ": the status and the body of the response
# ("200 file"), with "-" for the body of another status, except for that of a 412
# which is not a page of nginx ("412 failed"), "closed" when nginx closed the
# connection without a response, or "no answer" when none came in WAIT seconds.
# That of "socket" is what came on the connection, with " | " for the header after
# its first line. In a KEY with
# "_last_" the request is the last one of the connection: the client says so with
# "Connection: close", or with the end of what it sends.

require_relative '_private_nginx'

WAIT = 10
MODIFIED = Time.at(1_600_000_000)
SINCE = "If-Modified-Since: #{MODIFIED.getgm.strftime('%a, %d %b %Y %H:%M:%S GMT')}\r\n".freeze

# The upstream: "/range" has 25 bytes and answers a Range request, and "/socket"
# switches the protocol and sends its first bytes with the header.
PARTS = ('a'..'y').to_a.join.freeze
upstream = TCPServer.new('127.0.0.1', 18371)
Thread.new do
  loop do
    Thread.new(upstream.accept) do |sock|
      head = ''.b
      head << sock.readpartial(4096) until head.include?("\r\n\r\n")
      if head.start_with?('GET /socket')
        sock.write("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nfrom the upstream")
      else
        from, to = head[/^Range: bytes=(\d+-\d+)/i, 1].split('-').map(&:to_i)
        part = PARTS[from..to]
        sock.write("HTTP/1.1 206 Partial Content\r\nConnection: close\r\nETag: \"parts\"\r\nContent-Length: #{part.size}\r\n" \
                   "Content-Range: bytes #{from}-#{from + part.size - 1}/#{PARTS.size}\r\n\r\n#{part}")
      end
      sock.close
    rescue EOFError, Errno::ECONNRESET, Errno::EPIPE
      nil
    end
  end
end

class Client
  def initialize(sock, host)
    @sock = sock
    @host = host
    @data = ''.b
  end

  # Sends one request and returns its part of VALUE. A body follows the header
  # after 30 ms.
  def request(method, path, headers = '', body = nil)
    @sock.write("#{method} #{path} HTTP/1.1\r\nHost: #{@host}\r\n#{headers}\r\n")
    @sock.close_write if @last
    if body
      sleep 0.03
      @sock.write(body)
    end
    head = read { @data.slice!(0, @data.index("\r\n\r\n") + 4) if @data.include?("\r\n\r\n") }
    return head if head.is_a?(Symbol)

    status = head[%r{\AHTTP/1\.1 (\d+)}, 1].to_s
    return status if method == 'HEAD' || status == '304'

    length = head[/^Content-Length: (\d+)/i, 1].to_i
    body = read { @data.slice!(0, length) if @data.bytesize >= length }
    shown = status == '200' || (status == '412' && !body.to_s.start_with?('<html>'))
    "#{status} #{shown ? body : '-'}"
  rescue Errno::EPIPE, Errno::ECONNRESET
    :closed
  end

  # Sends the last request, and returns its part of VALUE and what comes after it.
  def last_request(method, path, headers)
    @last = headers.empty?
    [request(method, path, headers), read { 'data' unless @data.empty? }].join(', ')
  end

  # Sends one request and returns everything until the end of the connection.
  def all(path, headers)
    @sock.write("GET #{path} HTTP/1.1\r\nHost: #{@host}\r\n#{headers}\r\n")
    end_of_data = read { nil }
    end_of_data == :closed ? @data : end_of_data
  end

  private

  def read
    deadline = now + WAIT
    loop do
      found = yield
      return found if found

      left = deadline - now
      return :'no answer' if left <= 0 || !IO.select([@sock], nil, nil, left)

      chunk = @sock.read_nonblock(4096, exception: false)
      return :closed if chunk.nil?

      @data << chunk unless chunk == :wait_readable
    end
  rescue Errno::ECONNRESET
    :closed
  end

  def now
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end
end

WAITS = 'Nginx::Async::HTTP.sub_request "/check"; Nginx.return Nginx::DECLINED'.freeze

PARTS_FROM_CACHE = <<~CONF.freeze
  slice 10;
  proxy_cache parts;
  proxy_cache_key $host$uri$slice_range;
  proxy_cache_valid 206 1h;
  proxy_set_header Range $slice_range;
  proxy_pass http://127.0.0.1:18371;
CONF

# The locations of both servers of a speed: "SPEED.locations", whose locations
# have the handlers, and "SPEED.server", whose server block has a server rewrite
# handler that waits.
def servers(speed, check)
  <<~CONF
    server {
        listen 127.0.0.1:18370;
        server_name #{speed}.locations;
        root static;

        location = /check { #{check} }

        location /rewrite_and_access/ {
            alias static/;
            mruby_rewrite_handler_code '#{WAITS}';
            mruby_access_handler_code '#{WAITS}';
        }
        location /rewrite_and_auth_request/ {
            alias static/;
            mruby_rewrite_handler_code '#{WAITS}';
            auth_request /auth;
        }
        location = /auth { internal; return 204; }
        location /rewrite_and_refusal/ {
            alias static/;
            mruby_rewrite_handler_code '#{WAITS}';
            auth_request /refuse;
        }
        location = /refuse { internal; return 403; }
        location /three/ {
            mruby_rewrite_handler_code '#{WAITS}';
            mruby_access_handler_code '#{WAITS}';
            mruby_content_handler_code 'Nginx::Async::HTTP.sub_request "/refuse"; Nginx.rputs "file"';
        }

        # nginx goes on from "/access_and_index/" to index.html below it, and
        # the handler runs again
        location /access_and_index/ {
            alias static/;
            mruby_access_handler_code '#{WAITS}';
        }
        location /access_without_result/ {
            alias static/;
            mruby_access_handler_code 'Nginx::Async::HTTP.sub_request "/check"';
        }
        location /rewrite/ {
            alias static/;
            mruby_rewrite_handler_code '#{WAITS}';
        }
        location /access/ {
            alias static/;
            mruby_access_handler_code '#{WAITS}';
        }

        # nginx answers 412 for the output of the handler when the condition of the
        # request does not hold, and another location has the page for it
        location /rewrite_output/ {
            mruby_rewrite_handler_code 'Nginx::Async::HTTP.sub_request "/check"; Nginx.rputs "file"';
            error_page 412 /failed;
        }
        location /access_output/ {
            mruby_access_handler_code 'Nginx::Async::HTTP.sub_request "/check"; Nginx.rputs "file"';
            error_page 412 /failed;
        }
        location /content_output/ {
            mruby_content_handler_code 'Nginx::Async::HTTP.sub_request "/check"; Nginx.rputs "file"';
            error_page 412 /failed;
        }
        location = /failed { return 200 "failed"; }

        # the handler of the location that answers for the status waits as well
        location /error_page/ {
            mruby_access_handler_code 'Nginx::Async::HTTP.sub_request "/check"; Nginx.return Nginx::HTTP_FORBIDDEN';
            error_page 403 /rewrite/index.html;
        }
        location /redirect/ {
            mruby_access_handler_code 'Nginx::Async::HTTP.sub_request "/check"; Nginx.redirect "/rewrite/index.html"';
        }

        # nginx does not wait for an mruby_set handler
        location /set/ {
            alias static/;
            mruby_set_code $first 'Nginx::Async::HTTP.sub_request "/check"; "first"';
            mruby_set_code $second 'Nginx::Async::HTTP.sub_request "/check"; "second"';
        }
        location /set_and_access/ {
            alias static/;
            mruby_set_code $first 'Nginx::Async::HTTP.sub_request "/check"; "first"';
            mruby_access_handler_code '#{WAITS}';
        }
        location /set_and_output/ {
            mruby_set_code $first 'Nginx::Async::HTTP.sub_request "/check"; "first"';
            mruby_access_handler_code 'Nginx::Async::HTTP.sub_request "/check"; Nginx.rputs "file"';
        }
        location /set_and_content/ {
            mruby_set_code $first 'Nginx::Async::HTTP.sub_request "/check"; "first"';
            mruby_rewrite_handler_code '#{WAITS}';
            mruby_content_handler_code 'Nginx::Async::HTTP.sub_request "/check"; Nginx.rputs "file"';
        }
        location /set_and_redirect/ {
            mruby_set_code $first 'Nginx::Async::HTTP.sub_request "/check"; "first"';
            mruby_access_handler_code 'Nginx::Async::HTTP.sub_request "/check"; Nginx.redirect "/index.html"';
        }

        # nginx puts the response together from the parts in its cache
        location = /range {
            mruby_rewrite_handler_code '#{WAITS}';
            mruby_access_handler_code 'Nginx.return Nginx::OK';
            #{PARTS_FROM_CACHE}
        }
        location = /set_and_range {
            mruby_set_code $first 'Nginx::Async::HTTP.sub_request "/check"; "first"';
            #{PARTS_FROM_CACHE}
        }
        location = /socket {
            mruby_rewrite_handler_code '#{WAITS}';
            mruby_access_handler_code '#{WAITS}';
            proxy_http_version 1.1;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection upgrade;
            proxy_pass http://127.0.0.1:18371;
        }
    }

    server {
        listen 127.0.0.1:18370;
        server_name #{speed}.server;
        root static;
        mruby_server_rewrite_handler_code '
          Nginx::Async::HTTP.sub_request "/check" unless Nginx::Request.new.sub_request?
          Nginx.return Nginx::DECLINED
        ';

        location = /check { #{check} }
        location /try_files/ { try_files /none /index.html; }
        location /auth_request/ { alias static/; auth_request /auth; }
        location = /auth { internal; return 204; }
    }
  CONF
end

# The first request, then the next one on the connection
EXCHANGES = {}
{
  'server_rewrite_and_index' => ['server', '/'],
  'server_rewrite_and_try_files' => ['server', '/try_files/file'],
  'server_rewrite_and_auth_request' => ['server', '/auth_request/index.html'],
  'rewrite_and_access' => ['locations', '/rewrite_and_access/index.html'],
  'rewrite_and_auth_request' => ['locations', '/rewrite_and_auth_request/index.html'],
  'access_and_index' => ['locations', '/access_and_index/'],
  'access_without_result_and_index' => ['locations', '/access_without_result/'],
  'error_page' => ['locations', '/error_page/index.html'],
  'redirect' => ['locations', '/redirect/index.html'],
  'set' => ['locations', '/set/index.html'],
  'set_and_access' => ['locations', '/set_and_access/index.html'],
  'set_and_redirect' => ['locations', '/set_and_redirect/index.html'],
  'set_and_output' => ['locations', '/set_and_output/index.html'],
  'set_and_content' => ['locations', '/set_and_content/index.html']
}.each do |name, (server, path)|
  EXCHANGES["#{name}_get"] = [server, ['GET', path], ['GET', '/index.html']]
  EXCHANGES["#{name}_head"] = [server, ['HEAD', path], ['GET', '/index.html']]
  EXCHANGES["#{name}_304"] = [server, ['GET', path, SINCE], ['GET', '/index.html']]
end
%w[rewrite access access_without_result rewrite_and_access rewrite_output access_output content_output].each do |name|
  EXCHANGES["#{name}_412"] = ['locations', ['GET', "/#{name}/index.html", "If-Match: \"other\"\r\n"], ['GET', '/index.html']]
end
LAST = %w[rewrite_and_access rewrite_and_auth_request rewrite_and_refusal set_and_access three].freeze
EXCHANGES['cached_parts'] = ['locations', *([%w[GET /range]] * 3)]
EXCHANGES['set_cached_parts'] = ['locations', *([%w[GET /set_and_range]] * 3)]
EXCHANGES.freeze

# The locations of "SPEED.set". nginx does not wait for an mruby_set handler: in
# "/first/", its subrequest ends while the later handler waits, and in "/last/"
# after that handler has ended. "/ORDER/SET/HANDLER/" has the mruby_set handler
# that ends as SET says, and the later handler HANDLER.
SET_ENDS = {
  'value' => '"value"',
  'output' => 'Nginx.rputs "text"; "value"',
  'output_with_200' => 'Nginx.rputs "text"; Nginx.return Nginx::HTTP_OK',
  'status' => 'Nginx.return Nginx::HTTP_FORBIDDEN',
  'exception' => 'raise "from the mruby_set handler"'
}.freeze
HANDLERS = {
  'access_declined' => ['access', 'WAIT; Nginx.return Nginx::DECLINED'],
  'access_without_result' => ['access', 'WAIT'],
  'access_status' => ['access', 'WAIT; Nginx.return Nginx::HTTP_NOT_FOUND'],
  'access_redirect' => ['access', 'WAIT; Nginx.redirect "/target"'],
  'content_redirect' => ['content', 'WAIT; Nginx.redirect "/target"'],
  'content_url' => ['content', 'WAIT; Nginx.redirect "http://other.example/"'],
  'content_output' => ['content', 'WAIT; Nginx.rputs "handler"'],
  'content_output_and_sleep' => ['content', 'Nginx.rputs "hand"; Nginx::Async.sleep 100; Nginx.rputs "ler"']
}.freeze
# In "/last/", the location has its response before the mruby_set handler ends
# the request when the content handler wrote it, and the sleep is no wait for a
# subrequest.
SET_LOCATIONS = %w[first last].product(SET_ENDS.keys, HANDLERS.keys).reject do |order, set, handler|
  order == 'last' && (handler == 'content_output_and_sleep' || (handler == 'content_output' && set != 'value'))
end.freeze

def set_server(speed, check, later)
  locations = SET_LOCATIONS.map do |order, set, handler|
    paths = order == 'first' ? %w[/check /later] : %w[/later /check]
    phase, code = HANDLERS[handler]
    <<~CONF
      location /#{order}/#{set}/#{handler}/ {
          alias static/;
          mruby_set_code $x 'Nginx::Async::HTTP.sub_request "#{paths[0]}"; #{SET_ENDS[set]}';
          mruby_#{phase}_handler_code '#{code.sub('WAIT', "Nginx::Async::HTTP.sub_request \"#{paths[1]}\"")}';
      }
    CONF
  end
  <<~CONF
    server {
        listen 127.0.0.1:18370;
        server_name #{speed}.set;
        root static;

        location = /check { #{check} }
        location = /later { mruby_content_handler_code 'Nginx::Async.sleep #{later}; Nginx.rputs %q(ok)'; }
        location = /target { return 200 "target"; }
        #{locations.join}

        # nginx delays the second request, and the page for the 401
        location /limit_req/ {
            alias static/;
            limit_req zone=delayed burst=2;
            mruby_set_code $x 'Nginx::Async::HTTP.sub_request "/check"; "value"';
        }
        location /auth_delay/ {
            alias static/;
            auth_basic "test";
            auth_basic_user_file users;
            auth_delay 200ms;
            mruby_set_code $x 'Nginx::Async::HTTP.sub_request "/check"; "value"';
        }

        # the location answers while the subrequest runs, with 412 for a request whose
        # condition does not hold
        location /condition/ {
            alias static/;
            mruby_set_code $x 'Nginx::Async::HTTP.sub_request "/check"; "value"';
        }
        location /condition_page/ {
            alias static/;
            mruby_set_code $x 'Nginx::Async::HTTP.sub_request "/check"; "value"';
            error_page 412 /failed;
        }
        location = /failed { return 200 "failed"; }
        location /condition_and_two/ {
            alias static/;
            mruby_set_code $x 'Nginx::Async::HTTP.sub_request "/check"; "value"';
            mruby_set_code $y 'Nginx::Async::HTTP.sub_request "/later"; "value"';
        }
        # the response is in the cache after the first request
        location /condition_cached/ {
            mruby_set_code $x 'Nginx::Async::HTTP.sub_request "/check"; "value"';
            proxy_cache answers;
            proxy_cache_key $host$uri;
            proxy_cache_valid 200 1h;
            proxy_pass http://127.0.0.1:18370/;
        }
        # so are its parts, from which nginx puts it together
        location = /condition_parts {
            mruby_set_code $x 'Nginx::Async::HTTP.sub_request "/check"; "value"';
            #{PARTS_FROM_CACHE}
        }

        # nginx reads the body of the request while the subrequest runs
        location = /body {
            mruby_set_code $x 'Nginx::Async::HTTP.sub_request "/later"; "value"';
            proxy_pass http://127.0.0.1:18370/received;
        }
        location = /body_and_two {
            mruby_set_code $x 'Nginx::Async::HTTP.sub_request "/check"; "value"';
            mruby_set_code $y 'Nginx::Async::HTTP.sub_request "/later"; "value"';
            proxy_pass http://127.0.0.1:18370/received;
        }

        # the later handler sleeps, for a shorter or a longer time than the
        # subrequests take
        location /two_and_sleep_10/ {
            alias static/;
            mruby_set_code $x 'Nginx::Async::HTTP.sub_request "/check"; "value"';
            mruby_set_code $y 'Nginx::Async::HTTP.sub_request "/check"; "value"';
            mruby_access_handler_code 'Nginx::Async.sleep 10; Nginx.return Nginx::DECLINED';
        }
        location /two_and_sleep_100/ {
            alias static/;
            mruby_set_code $x 'Nginx::Async::HTTP.sub_request "/check"; "value"';
            mruby_set_code $y 'Nginx::Async::HTTP.sub_request "/check"; "value"';
            mruby_access_handler_code 'Nginx::Async.sleep 100; Nginx.return Nginx::DECLINED';
        }
        location = /body_and_sleep {
            mruby_set_code $x 'Nginx::Async::HTTP.sub_request "/check"; "value"';
            mruby_set_code $y 'Nginx::Async::HTTP.sub_request "/later"; "value"';
            mruby_access_handler_code 'Nginx::Async.sleep 10; Nginx.return Nginx::DECLINED';
            proxy_pass http://127.0.0.1:18370/received;
        }
        location = /received { return 200 "$content_length bytes"; }

        # auth_request refuses the request at once, and the handler of the location
        # that answers for the status waits as well
        location /refused/ {
            alias static/;
            mruby_set_code $x 'Nginx::Async::HTTP.sub_request "/check"; "value"';
            auth_request /refuse;
            error_page 403 /denied/index.html;
        }
        location /denied/ {
            alias static/;
            mruby_set_code $x 'Nginx::Async::HTTP.sub_request "/check"; "value"';
        }
        location = /refuse { internal; return 403; }

        # the location of auth_request has such a handler too, and waits for an upstream
        location /two_and_auth_request/ {
            alias static/;
            mruby_set_code $x 'Nginx::Async::HTTP.sub_request "/check"; "value"';
            mruby_set_code $y 'Nginx::Async::HTTP.sub_request "/check"; "value"';
            auth_request /allow_after_set;
        }
        location /two_and_refusal/ {
            alias static/;
            mruby_set_code $x 'Nginx::Async::HTTP.sub_request "/check"; "value"';
            mruby_set_code $y 'Nginx::Async::HTTP.sub_request "/check"; "value"';
            auth_request /refuse_after_set;
        }
        location = /allow_after_set {
            internal;
            mruby_set_code $x 'Nginx::Async::HTTP.sub_request "/check"; "value"';
            proxy_pass http://127.0.0.1:18370/received;
        }
        location = /refuse_after_set {
            internal;
            mruby_set_code $x 'Nginx::Async::HTTP.sub_request "/check"; "value"';
            proxy_pass http://127.0.0.1:18370/refused;
        }
        location = /refused { return 403; }

        # a third handler sleeps: it ends before the second subrequest or after it
        location /two_and_set_sleep_30/ {
            alias static/;
            mruby_set_code $x 'Nginx::Async::HTTP.sub_request "/check"; "value"';
            mruby_set_code $y 'Nginx::Async::HTTP.sub_request "/later"; "value"';
            mruby_set_code $z 'Nginx::Async.sleep 30; Nginx.return Nginx::DECLINED';
        }
        location /two_and_set_sleep_250/ {
            alias static/;
            mruby_set_code $x 'Nginx::Async::HTTP.sub_request "/check"; "value"';
            mruby_set_code $y 'Nginx::Async::HTTP.sub_request "/later"; "value"';
            mruby_set_code $z 'Nginx::Async.sleep 250; Nginx.return Nginx::DECLINED';
        }
        # nginx waits for the first handler, and the other two end while auth_request waits
        location /three_sleeps/ {
            alias static/;
            mruby_set_code $x 'Nginx::Async.sleep 1; Nginx.return Nginx::DECLINED';
            mruby_set_code $y 'Nginx::Async.sleep 10; Nginx::Async::HTTP.sub_request "/check"; "value"';
            mruby_set_code $z 'Nginx::Async.sleep 80; "value"';
            auth_request /later;
        }
    }
  CONF
end

# A GET and a HEAD request, then the next one on the connection. nginx closes the
# connection after its page for a 500.
SET_EXCHANGES = SET_LOCATIONS.to_h do |order, set, handler|
  path = "/#{order}/#{set}/#{handler}/index.html"
  requests = [['GET', path], ['HEAD', path], ['GET', '/index.html']]
  requests.delete_at(1) if set == 'exception'
  ["#{order}_#{set}_#{handler}", ['set', *requests]]
end
SET_EXCHANGES['limit_req'] = ['set', *([%w[GET /limit_req/index.html]] * 2), %w[HEAD /limit_req/index.html],
                              %w[GET /index.html]]
SET_EXCHANGES['auth_delay'] = ['set', %w[GET /auth_delay/index.html], %w[GET /index.html]]
%w[two_and_sleep_10 two_and_sleep_100 refused two_and_auth_request two_and_refusal two_and_set_sleep_30
   two_and_set_sleep_250 three_sleeps].each do |name|
  SET_EXCHANGES[name] = ['set', ['GET', "/#{name}/index.html"], ['HEAD', "/#{name}/index.html"], %w[GET /index.html]]
end
%w[body body_and_two body_and_sleep].each do |name|
  SET_EXCHANGES[name] = ['set', ['POST', "/#{name}", "Content-Length: 4\r\n", 'body'], %w[GET /index.html]]
end

# The conditions of a request for index.html
FAILS = { 'match' => "If-Match: \"other\"\r\n", 'since' => "If-Unmodified-Since: Mon, 01 Jan 1990 00:00:00 GMT\r\n" }.freeze
HOLDS = { 'match' => "If-Match: \"other\", \"#{MODIFIED.to_i.to_s(16)}-4\"\r\n", 'any' => "If-Match: *\r\n",
          'since' => SINCE.sub('Modified', 'Unmodified') }.freeze
%w[condition condition_page condition_and_two].product(%w[GET HEAD], FAILS.to_a) do |name, method, (key, header)|
  SET_EXCHANGES["#{name}_#{method}_#{key}_fails"] = ['set', [method, "/#{name}/index.html", header], %w[GET /index.html]]
end
HOLDS.each do |key, header|
  SET_EXCHANGES["condition_GET_#{key}_holds"] = ['set', ['GET', '/condition/index.html', header], %w[GET /index.html]]
end
SET_EXCHANGES['condition_cached'] = ['set', %w[GET /condition_cached/index.html],
                                     ['GET', '/condition_cached/index.html', HOLDS['match']],
                                     ['GET', '/condition_cached/index.html', FAILS['match']], %w[GET /index.html]]
%w[GET HEAD].product(FAILS.to_a).each do |method, (key, header)|
  SET_EXCHANGES["condition_parts_#{method}_#{key}_fails"] = ['set', %w[GET /condition_parts],
                                                             ['GET', '/condition_parts', "If-Match: \"parts\"\r\n"],
                                                             [method, '/condition_parts', header], %w[GET /index.html]]
end

def exchange_all(nginx, result, speed, all)
  # nginx has 64 connections
  all.each_slice(20) do |exchanges|
    threads = exchanges.to_h do |key, (server, *requests)|
      thread = Thread.new do
        sock = nginx.tcp(18370)
        client = Client.new(sock, "#{speed}.#{server}")
        parts = requests.map { |request| client.request(*request) }
        sock.close
        parts.join(', ')
      end
      [key, thread]
    end
    threads.each { |key, thread| result["#{speed}_#{key}"] = thread.value }
  end
end

def static_files(nginx)
  static = File.join(nginx.dir, 'static')
  FileUtils.mkdir_p(static)
  File.write(File.join(static, 'index.html'), 'file')
  File.utime(MODIFIED, MODIFIED, File.join(static, 'index.html'))
end

FAST = 'return 200 "ok";'.freeze
SLOW = "mruby_content_handler_code 'Nginx::Async.sleep 50; Nginx.rputs %q(ok)';".freeze

if ARGV[0] == 'set'
  private_nginx('async_next_request_set', <<~CONF) do |nginx, result|
    http {
        default_type text/plain;
        limit_req_zone $server_name zone=delayed:64k rate=5r/s;
        proxy_cache_path cache keys_zone=answers:128k;
        proxy_cache_path parts keys_zone=parts:128k;
    #{set_server('fast', FAST, 100)}
    #{set_server('slow', SLOW, 150)}
    }
  CONF
    static_files(nginx)
    %w[fast slow].each { |speed| exchange_all(nginx, result, speed, SET_EXCHANGES) }
  end
  exit
end

private_nginx('async_next_request', <<~CONF) do |nginx, result|
  http {
      default_type text/plain;
      proxy_cache_path cache keys_zone=parts:128k;
  #{servers('fast', FAST)}
  #{servers('slow', SLOW)}
  }
CONF
  static_files(nginx)
  %w[fast slow].each do |speed|
    exchange_all(nginx, result, speed, EXCHANGES)
    LAST.product(%w[GET HEAD], ['close', 'end']).map do |name, method, how|
      Thread.new do
        sock = nginx.tcp(18370)
        client = Client.new(sock, "#{speed}.locations")
        headers = how == 'close' ? "Connection: close\r\n" : ''
        result["#{speed}_#{name}_last_#{method}_#{how}"] = client.last_request(method, "/#{name}/index.html", headers)
        sock.close
      end
    end.each(&:join)
    sock = nginx.tcp(18370)
    data = Client.new(sock, "#{speed}.locations").all('/socket', "Connection: Upgrade\r\nUpgrade: websocket\r\n")
    sock.close
    result["#{speed}_socket"] = data.to_s.sub(/\r\n.*\r\n\r\n/m, ' | ').inspect
  end
end

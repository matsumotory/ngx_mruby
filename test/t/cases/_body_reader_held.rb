#!/usr/bin/env ruby
# Runs an nginx of its own (test/t/cases/_private_nginx.rb) whose locations
# hold the answer of an upstream until the code of the body reader has read it,
# and an upstream, and prints what the client gets. It runs with CRuby, like the
# other helpers in this directory, for test/t/cases/body_reader_held.rb.
#
# Usage: ruby test/t/cases/_body_reader_held.rb
#
# Ports: 18370 for nginx and 18371 for the upstream.
#
# It prints one "key=value" line for each observation, and the lines that
# private_nginx describes:
#   LOCATION ANSWER WHEN   the response to a request to /LOCATION/ANSWER:
#                    "STATUS|X-Cache|BODY", where X-Cache is
#                    $upstream_cache_status, an HTML page is printed as "a
#                    page", an event of a stream as its data, and a response
#                    that did not come as "none".
#                    LOCATION is held (the code lets the answer go on when the
#                    request has X-Release), page (the same with an error_page
#                    for 502) or mcp (Nginx::MCP::Pin, for a request with the id
#                    of the answer, or with another one). WHEN says what the
#                    client asked and whether the cache was still valid.
#   include VERSION ANSWER   the body of a page with an SSI include of an
#                    answer that the code lets go on, for HTTP/VERSION
#   request_body LOCATION SIZE   the response to a POST with a body of SIZE bytes,
#                    whose error_page asks the upstream: the number of bytes that
#                    the upstream got for the page, or "another body". LOCATION is
#                    held (the code does not let the answer go on) or filter (an
#                    output body filter raises)
#
# The answers of the upstream, all with an ETag:
#   error_500, closed   the answer once, and from then on a 500 or a closed
#                    connection, for which nginx sends the one that the cache has
#                    kept (proxy_cache_use_stale)
#   revalidated      the answer, and a 304 for If-None-Match, for which nginx
#                    sends the one of the cache (proxy_cache_revalidate)
#   full, empty      an answer with a body and one without

require_relative '_private_nginx'

FROM_CACHE = %w[error_500 closed revalidated].freeze
# nginx keeps the shorter body of a request in memory and writes the longer
# one, which is above client_body_buffer_size, to a file
SIZES = [1000, 200_000].freeze
FIELDS = "Connection: close\r\nETag: \"e\"\r\n"

# The event of a stream with the JSON-RPC error that answers the request with
# this id
def rpc_error(id)
  %(data: {"jsonrpc":"2.0","id":#{id},"error":{"code":-32000,"message":"busy"}}\n\n)
end

def request_body(size)
  ('0123456789abcdef' * (size / 16 + 1))[0, size]
end

def answer(path, head, body, asked)
  name = path[%r{[^/]*\z}]
  return '' if name == 'closed' && asked > 1
  return "HTTP/1.1 500 Internal Server Error\r\n#{FIELDS}Content-Length: 4\r\n\r\nfail" if name == 'error_500' && asked > 1
  return "HTTP/1.1 304 Not Modified\r\n#{FIELDS}\r\n" if head =~ /^If-None-Match:/i

  mcp = path.start_with?('/mcp/')
  text = mcp ? rpc_error(body[/"id":(\d+)/, 1]) : 'answer'
  text = '' if name == 'empty'
  text = body == request_body(body.bytesize) ? body.bytesize.to_s : 'another body' if head =~ /^X-Page:/i
  "HTTP/1.1 200 OK\r\n#{FIELDS}Content-Type: #{mcp ? 'text/event-stream' : 'text/plain'}\r\n" \
    "Content-Length: #{text.bytesize}\r\n\r\n#{text}"
end

upstream = TCPServer.new('127.0.0.1', 18371)
Thread.new do
  asked = Hash.new(0)
  loop do
    sock = upstream.accept
    head = ''.b
    head << sock.readpartial(4096) until head.include?("\r\n\r\n")
    head, body = head.split("\r\n\r\n", 2)
    body << sock.readpartial(4096) while body.bytesize < head[/^Content-Length: (\d+)/i, 1].to_i
    path = head.split(' ')[1]
    sock.write(answer(path, head, body, asked[path] += 1))
  rescue EOFError, Errno::ECONNRESET, Errno::EPIPE
    nil
  ensure
    sock&.close
  end
end

HELD = <<~'CONF'.freeze
  proxy_pass http://127.0.0.1:18371;
  mruby_rewrite_handler_code 'Nginx::Filter::Body.hold; Nginx.return Nginx::DECLINED';
  mruby_output_body_reader_code '
    Nginx::Filter::Body.new.release if Nginx::Request.new.headers_in["X-Release"]
  ';
CONF

private_nginx('body_reader_held', <<~CONF) do |nginx, result|
  http {
      access_log off;
      mruby_shared_dict pins 1m;
      proxy_cache_path cache keys_zone=answers:1m;
      proxy_cache_key $request_uri;
      proxy_cache_valid 200 1s;
      proxy_cache_methods GET POST;
      proxy_cache_use_stale error http_500;
      proxy_cache_revalidate on;
      add_header X-Cache $upstream_cache_status always;

      server {
          listen 127.0.0.1:18370;

          location /held/ {
              proxy_cache answers;
              #{HELD}
          }
          location /page/ {
              proxy_cache answers;
              error_page 502 = /page_for_502;
              #{HELD}
          }
          location = /page_for_502 { return 503 "the error page"; }

          location /mcp/ {
              proxy_cache answers;
              proxy_pass http://127.0.0.1:18371;
              mruby_enable_read_request_body on;
              mruby_access_handler_code '
                mcp = Nginx::MCP::Request.current
                Nginx::MCP::Pin.new("pins", "server").check(mcp) if mcp
              ';
              mruby_output_body_reader_code 'Nginx::MCP.read_response' max_size=64k;
          }

          location /include/ {
              ssi on;
              default_type text/html;
              return 200 'before <!--# include virtual="/answer/$arg_answer" --> after';
          }
          location /answer/ {
              #{HELD}
          }

          location = /request_body/held {
              error_page 502 = @page_of_upstream;
              #{HELD}
          }
          location = /request_body/filter {
              error_page 500 = @page_of_upstream;
              proxy_pass http://127.0.0.1:18371;
              mruby_output_body_filter_code 'raise "body filter"';
          }
          location @page_of_upstream {
              proxy_pass http://127.0.0.1:18371;
              proxy_set_header X-Page 1;
          }
      }
  }
CONF
  ask = lambda do |path, fields = '', body = nil|
    fields += "Content-Length: #{body.bytesize}\r\n" if body
    raw = nginx.exchange(nginx.tcp(18370), "#{body ? 'POST' : 'GET'} #{path} HTTP/1.1\r\nHost: localhost\r\n" \
                                           "Connection: close\r\n#{fields}\r\n#{body}")
    head, got = raw.split("\r\n\r\n", 2)
    got = got.to_s.start_with?('<html>') ? 'a page' : got.to_s[/^data: (.*)/, 1] || got
    head ? [head.split(' ')[1], head[/^X-Cache: ([^\r]*)/, 1], got].join('|') : 'none'
  end
  release = "X-Release: 1\r\n"
  list = lambda do |name, id|
    ask.call("/mcp/#{name}", "Content-Type: application/json\r\n", %({"jsonrpc":"2.0","id":#{id},"method":"tools/list"}))
  end

  FROM_CACHE.each do |name|
    %w[held page].each do |location|
      result["#{location} #{name} first"] = ask.call("/#{location}/#{name}", release)
      result["#{location} #{name} cached"] = ask.call("/#{location}/#{name}")
    end
    result["mcp #{name} first"] = list.call(name, 1)
    result["mcp #{name} cached, another id"] = list.call(name, 2)
  end
  # the time of proxy_cache_valid
  sleep 2.1
  FROM_CACHE.each do |name|
    %w[held page].each do |location|
      result["#{location} #{name} expired"] = ask.call("/#{location}/#{name}")
      result["#{location} #{name} expired, released"] = ask.call("/#{location}/#{name}", release)
    end
    result["mcp #{name} expired, another id"] = list.call(name, 2)
    result["mcp #{name} expired"] = list.call(name, 1)
  end

  %w[1.0 1.1].each do |version|
    %w[full empty].each do |name|
      raw = nginx.exchange(nginx.tcp(18370), "GET /include/?answer=#{name} HTTP/#{version}\r\nHost: localhost\r\n" \
                                             "Connection: close\r\n#{release}\r\n")
      body = raw.split("\r\n\r\n", 2)[1]
      body = body.scan(/\h+\r\n(.*?)\r\n/m).join if raw =~ /^Transfer-Encoding: chunked/i
      result["include #{version} #{name}"] = body
    end
  end

  %w[held filter].product(SIZES).each do |location, size|
    result["request_body #{location} #{size}"] = ask.call("/request_body/#{location}", '', request_body(size))
  end
end

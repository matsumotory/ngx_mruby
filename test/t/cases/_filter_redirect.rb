#!/usr/bin/env ruby
# Starts an nginx whose output filters call Nginx.redirect with a path, and an
# upstream, sends requests and prints what nginx answered. The test nginx of
# test.sh is a single process, and a worker process that ends takes the other
# cases with it, so this file runs an nginx of its own with a master process,
# like test/t/cases/_upstream_earlyresp.rb.
#
# Usage: ruby test/t/cases/_filter_redirect.rb
#
# NGINX_INSTALL_DIR names the nginx that test.sh installed. It uses the prefix
# NGINX_INSTALL_DIR/filter_redirect/, the port 18303 for the requests and
# 18304 for the upstream, and writes its error log to
# NGINX_INSTALL_DIR/logs/filter_redirect.error.log and its standard output and
# error to logs/filter_redirect.stderr.log, where the sanitizer check of CI
# reads them.
#
# It prints one "key=value" line for each observation:
#   FILTER FROM TO   the answer to a request to /from/FILTER/FROM, whose output
#                    filter FILTER (header or body) redirects to /to/TO, and to
#                    GET /next on the same connection: the status line and the
#                    body of the first response, the status line and the body
#                    of the second one, the bytes after it, and how the
#                    connection ended, joined with "|". An HTML page is
#                    printed as "a page", a body of more than 100 bytes as its
#                    size, and a response that did not come as "none". The
#                    status line of a response with a Location header has
#                    " and Location" after it.
#   page FILTER      the same for a page with two SSI includes of such
#                    locations
#   auth FILTER, sub_request FILTER  the same for a location that asks such a
#                    location with auth_request, and for a handler that prints
#                    the body of its Nginx::Async::HTTP.sub_request
#   request_body FILTER FROM SIZE   the same for a POST with a body of SIZE
#                    bytes to /from/FILTER/FROM, whose target answers with the
#                    method and the number of bytes that it got, or with
#                    "another body"
#   self FILTER      the same for a location that redirects to itself
#   more FILTER      the same for a filter that calls Nginx.redirect with
#                    another path and with a URL after the first call
#   precondition FILTER FROM TO   the same as FILTER FROM TO for a request whose
#                    If-Match does not hold: nginx answers 412 in place of the
#                    response, and the filter runs on that answer
#   workers          error-log lines about a worker that ended on a signal or a
#                    code other than 0, joined with "|"
#   exit             "exited N" or "ended by signal N" of the master after SIGQUIT
#   sanitizer        the first sanitizer line of the two logs, when there is one
#   error            only when a step failed; the other keys may then be missing

require 'socket'
require 'fileutils'

LIMIT = 30 # seconds for the start, for each exchange and for the stop
PORT = 18303 # nginx
UPSTREAM = 18304 # upstream

ANSWERS = {
  '/ok' => "HTTP/1.1 200 OK\r\nETag: \"x\"\r\nContent-Length: 8\r\n\r\noriginal",
  '/chunked' => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\noriginal\r\n0\r\n\r\n",
  '/not_found' => "HTTP/1.1 404 Nothing Here\r\nContent-Length: 8\r\n\r\noriginal",
  '/not_modified' => "HTTP/1.1 304 Not Modified\r\nETag: \"x\"\r\nContent-Length: 8\r\n\r\n",
  '/target' => "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\ntarget",
  '/target_chunked' => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\ntarget\r\n0\r\n\r\n"
}.freeze

# The body of a request of SIZE bytes. nginx keeps the shorter one in memory and
# writes the longer one, which is above client_body_buffer_size, to a file.
SIZES = [1000, 200_000].freeze

def request_body(size)
  ('0123456789abcdef' * (size / 16 + 1))[0, size]
end

# The locations of /from/FILTER/: the response that the filter runs on
FROM = {
  'static' => 'alias __PREFIX__original.txt;',
  'long' => 'alias __PREFIX__long.txt;',
  'handler' => %q(mruby_content_handler_code 'Nginx.rputs "original"';),
  'access' => %q(alias __PREFIX__original.txt; mruby_access_handler_code 'Nginx.rputs "original"';),
  'upstream' => 'proxy_pass http://127.0.0.1:__UPSTREAM__/ok;',
  'unbuffered' => 'proxy_pass http://127.0.0.1:__UPSTREAM__/ok; proxy_buffering off;',
  'chunked' => 'proxy_pass http://127.0.0.1:__UPSTREAM__/chunked;',
  'not_found' => 'proxy_pass http://127.0.0.1:__UPSTREAM__/not_found;',
  'not_modified' => 'proxy_pass http://127.0.0.1:__UPSTREAM__/not_modified;',
  'to_cache' => 'proxy_pass http://127.0.0.1:__UPSTREAM__/ok; proxy_cache z; proxy_cache_key $uri; proxy_cache_valid any 1m;',
  'cached' => 'proxy_pass http://127.0.0.1:__UPSTREAM__/ok; proxy_cache z; proxy_cache_key cached; proxy_cache_valid any 1m;',
  # a key of its own for each request: the response is never in the cache yet
  'uncached' => 'proxy_pass http://127.0.0.1:__UPSTREAM__/ok; proxy_cache z; proxy_cache_key $request_id; proxy_cache_valid any 1m;',
  'fastcgi' => 'fastcgi_pass 127.0.0.1:__UPSTREAM__; fastcgi_param REQUEST_METHOD GET;',
  'fastcgi_unbuffered' => 'fastcgi_pass 127.0.0.1:__UPSTREAM__; fastcgi_param REQUEST_METHOD GET; fastcgi_buffering off;'
}.freeze

# The locations of /to/: the one that answers
TO = {
  'return' => 'return 200 "target";',
  'no_content' => 'return 204;',
  'long' => 'alias __PREFIX__long.txt;',
  'listing/' => 'alias __PREFIX__listing/; autoindex on;',
  'handler' => %q(mruby_content_handler_code 'Nginx.rputs "target"';),
  'wait' => %q(mruby_content_handler_code 'Nginx::Async.sleep 10; Nginx.rputs "target"';),
  'access' => %q(mruby_access_handler_code 'true'; mruby_content_handler_code 'Nginx.rputs "target"';),
  'upstream' => 'proxy_pass http://127.0.0.1:__UPSTREAM__/target;',
  'chunked' => 'proxy_pass http://127.0.0.1:__UPSTREAM__/target_chunked;'
}.freeze

FILTER = %q(mruby_output___FILTER___filter_code 'Nginx.redirect Nginx::Request.new.headers_in["X-Target"]';)

def now
  Process.clock_gettime(Process::CLOCK_MONOTONIC)
end

def describe(status)
  status.signaled? ? "ended by signal #{status.termsig}" : "exited #{status.exitstatus}"
end

def port_open?(port)
  TCPSocket.new('127.0.0.1', port).close
  true
rescue Errno::ECONNREFUSED
  false
end

# A record of the FastCGI protocol for request 1
def fastcgi_record(type, content)
  [1, type, 1, content.bytesize, 0, 0].pack('CCnnCC') + content
end

def serve(sock)
  head = +''.b
  head << sock.readpartial(65_536) until head.include?("\r\n\r\n") || head.start_with?("\x01".b)
  if head.start_with?("\x01".b)
    # the body, and later the record that ends the request
    sock.write(fastcgi_record(6, "Status: 200 OK\r\nContent-Length: 8\r\n\r\noriginal"))
    sleep 0.2
    sock.write(fastcgi_record(6, '') + fastcgi_record(3, "\0" * 8))
  else
    head, body = head.split("\r\n\r\n", 2)
    length = head[/^content-length: (\d+)/i, 1].to_i
    body << sock.readpartial(65_536) while body.bytesize < length
    method, path = head.split(' ')
    if path == '/received'
      answer = body == request_body(length) ? "#{method} #{length}" : 'another body'
      sock.write("HTTP/1.1 200 OK\r\nContent-Length: #{answer.bytesize}\r\n\r\n#{answer}")
    else
      sock.write(ANSWERS.fetch(path))
    end
  end
rescue IOError, SystemCallError
  nil
ensure
  sock.close
end

# Takes the first response off raw, by the rules of HTTP/1.1: [status line,
# body, the bytes after it]
def split(raw)
  head, rest = raw.split("\r\n\r\n", 2)
  return ['none', '', raw] if rest.nil?

  line = head.split("\r\n")[0]
  line += ' and Location' if head =~ /^location:/i
  body = +''.b
  if line =~ %r{\AHTTP/1.1 (204|304)}
    nil
  elsif head =~ /^transfer-encoding: chunked/i
    loop do
      size, rest = rest.split("\r\n", 2)
      size = size.to_s.to_i(16)
      body << rest.to_s.byteslice(0, size).to_s
      rest = rest.to_s.byteslice(size + 2..).to_s
      break if size.zero?
    end
  elsif (length = head[/^content-length: (\d+)/i, 1])
    body = rest.byteslice(0, length.to_i)
    rest = rest.byteslice(length.to_i..).to_s
  else
    body, rest = rest, ''.b
  end
  body = 'a page' if body =~ %r{\A<html>.*</html>\r\n( *|<!--.*-->\r\n)*\z}m
  body = "#{body.bytesize} bytes" if body.bytesize > 100
  [line, body, rest]
end

# A request to path, a POST when it has a body, and GET /next on one connection,
# sent at once
def exchange(path, target = nil, fields = '', body = nil)
  received = ''.b
  ended =
    begin
      Socket.tcp('127.0.0.1', PORT, connect_timeout: LIMIT) do |sock|
        fields += "Content-Length: #{body.bytesize}\r\n" if body
        sock.write("#{body ? 'POST' : 'GET'} #{path} HTTP/1.1\r\nHost: localhost\r\n" \
                   "#{"X-Target: #{target}\r\n" if target}#{fields}\r\n#{body}" \
                   "GET /next HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        deadline = now + 5
        loop do
          remaining = deadline - now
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
  line, body, rest = split(received)
  next_line, next_body, rest = split(rest)
  rest = "#{rest.bytesize} bytes" if rest.bytesize > 100
  [line, body, next_line, next_body, rest, ended].join('|').inspect[1..-2]
end

class FilterRedirect
  def initialize
    @install = ENV.fetch('NGINX_INSTALL_DIR')
    @prefix = File.join(@install, 'filter_redirect') + '/'
    @log = File.join(@install, 'logs', 'filter_redirect.error.log')
    @stderr = File.join(@install, 'logs', 'filter_redirect.stderr.log')
    @pid = nil
    @result = {}
  end

  def run
    upstream = TCPServer.new('127.0.0.1', UPSTREAM)
    Thread.new { loop { Thread.new(upstream.accept) { |sock| serve(sock) } } }
    start
    exchange('/fill_cache')
    %w[header body].each do |filter|
      FROM.each_key do |from|
        # the responses of a static file and of an upstream go to every target
        (%w[static upstream].include?(from) ? TO.keys : %w[return upstream access]).each do |to|
          @result["#{filter} #{from} #{to}"] = exchange("/from/#{filter}/#{from}", "/to/#{to}")
        end
      end
      %w[static handler access to_cache cached uncached].each do |from|
        %w[return long handler upstream wait access].each do |to|
          @result["precondition #{filter} #{from} #{to}"] =
            exchange("/from/#{filter}/#{from}", "/to/#{to}", "If-Match: \"none\"\r\n")
        end
      end
      %w[upstream unbuffered].product(SIZES).each do |from, size|
        @result["request_body #{filter} #{from} #{size}"] =
          exchange("/from/#{filter}/#{from}", '/to/received', '', request_body(size))
      end
      %w[page auth sub_request more].each do |name|
        @result["#{name} #{filter}"] = exchange("/#{name}/#{filter}", '/to/return')
      end
    end
    %w[header body].each do |filter|
      @result["self #{filter}"] = exchange("/from/#{filter}/static", "/from/#{filter}/static")
    end
  rescue StandardError => e
    @result['error'] = "#{e.class}: #{e.message}".gsub("\n", ' ')
  ensure
    @result['exit'] = stop if @pid
    if File.exist?(@log)
      @result['workers'] = File.read(@log).scan(/worker process [0-9]+ exited (?!with code 0)[^\n]*/).join('|')
    end
    sanitizer = [@log, @stderr].select { |f| File.exist?(f) }.flat_map { |f| File.read(f).scrub.split("\n") }
                               .find { |l| l =~ /runtime error:|AddressSanitizer|LeakSanitizer/ }
    @result['sanitizer'] = sanitizer.strip if sanitizer
    @result.each { |key, value| puts "#{key}=#{value}" }
  end

  private

  # sndbuf makes a response of 200 kB need more than one write
  def configuration
    so = File.join(@install, 'modules', 'ngx_http_mruby_module.so')
    locations = TO.map { |name, content| "location = /to/#{name} { #{content} }" }
    %w[header body].each do |filter|
      code = FILTER.sub('__FILTER__', filter)
      FROM.each { |name, content| locations << "location = /from/#{filter}/#{name} { #{content} #{code} }" }
      locations << "location = /page/#{filter} { ssi on; default_type text/html; return 200 'before " \
                   "<!--# include virtual=\"/from/#{filter}/static\" --> between " \
                   "<!--# include virtual=\"/from/#{filter}/upstream\" --> after'; }"
      locations << "location = /auth/#{filter} { auth_request /from/#{filter}/static; alias __PREFIX__original.txt; }"
      locations << "location = /sub_request/#{filter} { mruby_rewrite_handler_code '" \
                   "Nginx::Async::HTTP.sub_request \"/from/#{filter}/static\"; " \
                   "Nginx.rputs Nginx::Async::HTTP.last_response.body'; }"
      locations << "location = /more/#{filter} { alias __PREFIX__original.txt; mruby_output_#{filter}_filter_code '" \
                   'Nginx.redirect "/to/return"; Nginx.redirect "/to/no_content"; ' \
                   "Nginx.redirect \"http://127.0.0.1/\"'; }"
    end
    conf = <<~CONF
      #{File.exist?(so) ? "load_module #{so};" : ''}
      daemon off;
      master_process on;
      worker_processes 1;
      pid __PREFIX__nginx.pid;
      error_log #{@log} notice;
      events { worker_connections 64; }
      http {
          access_log off;
          proxy_cache_path __PREFIX__cache keys_zone=z:1m;
          server {
              listen 127.0.0.1:#{PORT} sndbuf=16k;
              location = /next { return 200 "next response"; }
              location = /to/received { proxy_pass http://127.0.0.1:__UPSTREAM__/received; }
              location = /fill_cache {
                  proxy_pass http://127.0.0.1:__UPSTREAM__/ok;
                  proxy_cache z;
                  proxy_cache_key cached;
                  proxy_cache_valid any 1m;
              }
              #{locations.join("\n        ")}
          }
      }
    CONF
    conf.gsub('__PREFIX__', @prefix).gsub('__UPSTREAM__', UPSTREAM.to_s)
  end

  def start
    raise "port #{PORT} is already in use" if port_open?(PORT)

    FileUtils.rm_rf(@prefix)
    FileUtils.mkdir_p(File.join(@prefix, 'listing'))
    FileUtils.rm_f([@log, @stderr])
    File.write(File.join(@prefix, 'original.txt'), 'original')
    File.write(File.join(@prefix, 'long.txt'), '0123456789' * 20_000)
    File.write(File.join(@prefix, 'listing', 'file.txt'), 'file')
    conf = File.join(@prefix, 'nginx.conf')
    File.write(conf, configuration)
    @pid = Process.spawn(File.join(@install, 'sbin', 'nginx'), '-p', @prefix, '-c', conf, '-e', @log,
                         out: @stderr, err: [:child, :out], pgroup: true)
    deadline = now + LIMIT
    until port_open?(PORT)
      if Process.waitpid(@pid, Process::WNOHANG)
        @pid = nil
        raise "nginx ended during the start: #{describe($?)}"
      end
      raise "nginx did not listen on #{PORT} within #{LIMIT} seconds" if now > deadline

      sleep 0.1
    end
  end

  # SIGQUIT, and SIGKILL to a master that does not exit in time and to its
  # worker
  def stop
    Process.kill(:QUIT, @pid)
    deadline = now + LIMIT
    until Process.waitpid(@pid, Process::WNOHANG)
      if now > deadline
        Process.kill(:KILL, -@pid)
        Process.waitpid(@pid)
        return "killed after #{LIMIT} seconds"
      end
      sleep 0.1
    end
    describe($?)
  end
end

FilterRedirect.new.run

#!/usr/bin/env ruby
# Starts a mock upstream that answers before it has read the request body (an
# "early response") and keeps the connection, an nginx with
# mruby_upstream_keepalive and proxy_request_buffering off in front of it, sends
# one request whose body nginx has not finished sending when the response
# arrives, then a second request, and prints which upstream connection served
# each. nginx's own keepalive does not keep a connection whose request body was
# not fully sent; mruby_upstream_keepalive kept it before this release, so the
# second request could be served on it. The test nginx of test.sh is a single
# process, so this file runs an nginx of its own, like
# test/t/cases/_upstream_notify.rb.
#
# Usage: ruby test/t/cases/_upstream_earlyresp.rb
#
# NGINX_INSTALL_DIR names the nginx that test.sh installed. It uses the prefix
# NGINX_INSTALL_DIR/upstream_earlyresp/, the port 18205 for the requests and
# 18206 for the mock upstream, and writes its error log to
# NGINX_INSTALL_DIR/logs/upstream_earlyresp.error.log and its standard output
# and error to logs/upstream_earlyresp.stderr.log, where the sanitizer check of
# CI reads them.
#
# It prints one "key=value" line for each observation:
#   a_conn, b_conn   the upstream connection id (from the mock) that served each
#                    request, or "-" when there was no response
#   reuse            "yes" when the two requests shared one upstream connection
#   a_status, b_status  the status of each response, or "none"
#   upstream_conns   how many connections the mock accepted
#   workers          error-log lines about a worker that ended on a signal or a
#                    code other than 0, joined with "|"
#   exit             "exited N" or "ended by signal N" of the master after SIGQUIT
#   sanitizer        the first sanitizer line of the two logs, when there is one
#   error            only when a step failed; the other keys may then be missing

require 'socket'
require 'fileutils'

LIMIT = 30 # seconds for the start, for each request and for the stop
PORT = 18205 # nginx
MOCK = 18206 # mock upstream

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

# A mock HTTP/1.1 upstream. For each connection it answers the first request as
# soon as it has the request header, with a keep-alive response that names the
# connection in X-Up-Conn, and without reading the request body. It does not
# drain the body, so a connection that is reused shows the earlier request's
# body before the next request; a connection that nginx opens fresh gets a new
# id.
class MockUpstream
  def initialize(port)
    @server = TCPServer.new('127.0.0.1', port)
    @conns = 0
    @threads = []
    @stop = false
  end

  attr_reader :conns

  def start
    @acceptor = Thread.new do
      until @stop
        begin
          sock = @server.accept
        rescue IOError, Errno::EBADF
          break
        end
        id = (@conns += 1)
        @threads << Thread.new { serve(sock, id) }
      end
    end
  end

  def serve(sock, id)
    buf = ''.b
    loop do
      buf << sock.readpartial(4096) until buf.include?("\r\n\r\n")
      body = "conn=#{id}\n"
      sock.write("HTTP/1.1 200 OK\r\nContent-Length: #{body.bytesize}\r\n" \
                 "X-Up-Conn: #{id}\r\nConnection: keep-alive\r\n\r\n#{body}")
      buf = buf.split("\r\n\r\n", 2)[1] || ''.b # keep any body bytes already read
    end
  rescue EOFError, IOError, Errno::ECONNRESET, Errno::EPIPE
    # the connection was closed
  ensure
    sock.close unless sock.closed?
  end

  def stop
    @stop = true
    begin
      @server.close
    rescue IOError
      nil
    end
    @acceptor&.join(LIMIT)
    @threads.each(&:kill)
  end
end

# [status, upstream connection id] of the response on sock, or ['none', '-'].
def read_response(sock)
  deadline = now + LIMIT
  data = ''.b
  loop do
    remaining = deadline - now
    break if remaining <= 0
    break unless IO.select([sock], nil, nil, remaining)

    chunk = sock.read_nonblock(4096, exception: false)
    break if chunk.nil? # the upstream closed

    next if chunk == :wait_readable

    data << chunk
    next unless (i = data.index("\r\n\r\n"))

    length = data[0, i][/content-length:\s*(\d+)/i, 1]
    break if length.nil? || data.bytesize >= i + 4 + length.to_i
  end
  [data[%r{\AHTTP/1\.1 (\d+)}, 1] || 'none', data[/x-up-conn:\s*(\d+)/i, 1] || '-']
end

# POST with a body larger than the 200 bytes it sends before it reads the
# response. With proxy_request_buffering off, nginx forwards the request header
# to the upstream before the body is complete, so the mock's early response
# arrives while the body is not fully sent.
def request_a
  Socket.tcp('127.0.0.1', PORT, connect_timeout: LIMIT) do |sock|
    sock.write("POST /a HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1048576\r\n\r\n")
    sock.write('A' * 200)
    read_response(sock)
  end
rescue Errno::ECONNRESET, Errno::EPIPE
  ['none', '-']
end

def request_b
  Socket.tcp('127.0.0.1', PORT, connect_timeout: LIMIT) do |sock|
    sock.write("GET /b HTTP/1.1\r\nHost: localhost\r\n\r\n")
    read_response(sock)
  end
rescue Errno::ECONNRESET, Errno::EPIPE
  ['none', '-']
end

class UpstreamEarlyResp
  def initialize
    @install = ENV.fetch('NGINX_INSTALL_DIR')
    @prefix = File.join(@install, 'upstream_earlyresp') + '/'
    @log = File.join(@install, 'logs', 'upstream_earlyresp.error.log')
    @stderr = File.join(@install, 'logs', 'upstream_earlyresp.stderr.log')
    @pid = nil
    @mock = MockUpstream.new(MOCK)
    @result = {}
  end

  def run
    @mock.start
    start
    a_status, a_conn = request_a
    sleep 0.3 # let nginx finish the first request (free the upstream peer) before the second
    b_status, b_conn = request_b
    @result['a_status'] = a_status
    @result['a_conn'] = a_conn
    @result['b_status'] = b_status
    @result['b_conn'] = b_conn
    @result['reuse'] = a_conn != '-' && a_conn == b_conn ? 'yes' : 'no'
    @result['upstream_conns'] = @mock.conns.to_s
  rescue StandardError => e
    @result['error'] = "#{e.class}: #{e.message}".gsub("\n", ' ')
  ensure
    @result['exit'] = stop if @pid
    @mock.stop
    if File.exist?(@log)
      @result['workers'] = File.read(@log).scan(/worker process [0-9]+ exited (?!with code 0)[^\n]*/).join('|')
    end
    sanitizer = [@log, @stderr].select { |f| File.exist?(f) }.flat_map { |f| File.read(f).scrub.split("\n") }
                               .find { |l| l =~ /runtime error:|AddressSanitizer|LeakSanitizer/ }
    @result['sanitizer'] = sanitizer.strip if sanitizer
    @result.each { |key, value| puts "#{key}=#{value}" }
  end

  private

  def configuration
    so = File.join(@install, 'modules', 'ngx_http_mruby_module.so')
    <<~CONF
      #{File.exist?(so) ? "load_module #{so};" : ''}
      daemon off;
      master_process on;
      worker_processes 1;
      pid #{@prefix}nginx.pid;
      error_log #{@log} notice;
      events { worker_connections 64; }
      http {
          access_log off;
          upstream earlyresp_be {
              server 127.0.0.1:#{MOCK};
              mruby_upstream_keepalive 16;
          }
          server {
              listen 127.0.0.1:#{PORT};
              location / {
                  proxy_pass http://earlyresp_be;
                  proxy_http_version 1.1;
                  proxy_set_header Connection "";
                  proxy_request_buffering off;
              }
          }
      }
    CONF
  end

  def start
    raise "port #{PORT} is already in use" if port_open?(PORT)

    FileUtils.rm_rf(@prefix)
    FileUtils.mkdir_p(@prefix)
    FileUtils.rm_f([@log, @stderr])
    conf = File.join(@prefix, 'nginx.conf')
    File.write(conf, configuration)
    @pid = Process.spawn(File.join(@install, 'sbin', 'nginx'), '-p', @prefix, '-c', conf, '-e', @log,
                         out: @stderr, err: [:child, :out])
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

  # SIGQUIT, and SIGKILL to a master that does not exit in time
  def stop
    Process.kill(:QUIT, @pid)
    deadline = now + LIMIT
    until Process.waitpid(@pid, Process::WNOHANG)
      if now > deadline
        Process.kill(:KILL, @pid)
        Process.waitpid(@pid)
        return "killed after #{LIMIT} seconds"
      end
      sleep 0.1
    end
    describe($?)
  end
end

UpstreamEarlyResp.new.run

#!/usr/bin/env ruby
# Runs nginx with a master process and one worker in front of two servers of
# its own, sends it requests through upstream blocks that have
# mruby_upstream_keepalive, stops it, and prints what it observed. The test
# nginx of test.sh is a single process that reads every fragment of
# test/conf/conf.d/ in every version of nginx, so
# test/t/cases/upstream_keepalive_notify.rb runs this file, for the directives
# that only some versions know and to see whether the worker stays.
#
# Usage: ruby test/t/cases/_upstream_notify.rb sticky|least_time
#
# NGINX_INSTALL_DIR names the nginx that test.sh installed. The nginx of a
# mode uses the prefix NGINX_INSTALL_DIR/upstream_notify/MODE/, the port 18202
# for the requests and 18203 and 18204 for the servers of the upstream blocks,
# which answer with their port. It writes its error log to
# NGINX_INSTALL_DIR/logs/upstream_notify_MODE.error.log, and its standard
# output and error to logs/upstream_notify_MODE.stderr.log, where the
# sanitizer check of CI reads them.
#
# It prints one "key=value" line for each observation:
#   BLOCK     for each upstream block of the mode, the answers of its requests
#             in order, joined with "|": "STATUS BODY", or "no response" when
#             nginx closes the connection without one
#   workers   the lines of the error log about a worker that ended on a signal
#             or with a code other than 0, joined with "|"
#   exit      "exited N" or "ended by signal N" of the master after SIGQUIT,
#             or why it did not end
#   sanitizer the first sanitizer line of the two logs, when there is one
#   error     only when a step failed; the other keys may then be missing

require 'socket'
require 'fileutils'

LIMIT = 30 # seconds for the start, for each request and for the stop
PORT = 18202
SERVERS = [18203, 18204].freeze

# Both blocks learn a session from the header X-Session of a response (the
# argument new of its request) and look it up in the argument session. With
# the parameter "header", sticky learns when nginx calls peer.notify, and at
# no other time. The blocks differ in the order of the two directives, which
# is the order in which their modules wrap the peer of a request.
#
# No session is known at the first request, so round robin gives it to a
# server; the four after it belong to its session.
STICKY = {
  blocks: <<'CONF',
    upstream sticky_before {
        server 127.0.0.1:18203;
        server 127.0.0.1:18204;
        sticky learn create=$upstream_http_x_session lookup=$arg_session zone=sticky_before:512k header;
        mruby_upstream_keepalive 4;
    }

    upstream sticky_after {
        server 127.0.0.1:18203;
        server 127.0.0.1:18204;
        mruby_upstream_keepalive 4;
        sticky learn create=$upstream_http_x_session lookup=$arg_session zone=sticky_after:512k header;
    }

    server {
        listen 127.0.0.1:18203;
        listen 127.0.0.1:18204;
        add_header X-Session $arg_new;
        return 200 "$server_port";
    }
CONF
  requests: {
    'sticky_before' => ['?new=abc'] + ['?session=abc'] * 4,
    'sticky_after' => ['?new=abc'] + ['?session=abc'] * 4,
  },
}.freeze

# least_time takes the time of the header from peer.notify when it has the
# parameters "header" and "inflight", and from no other place. The server of
# port 18204 sends its header after a second, so once each server has
# answered a request, the rest go to the other one. For a server that it has
# not used yet, nginx counts how many fail_timeouts have passed since 1970 and
# shifts by that number, which UndefinedBehaviorSanitizer reports; with
# fail_timeout=100y, it does not shift.
LEAST_TIME = {
  blocks: <<'CONF',
    upstream least_time {
        least_time header inflight;
        server 127.0.0.1:18203 fail_timeout=100y;
        server 127.0.0.1:18204 fail_timeout=100y;
        mruby_upstream_keepalive 4;
    }

    server {
        listen 127.0.0.1:18203;
        return 200 "$server_port";
    }

    server {
        listen 127.0.0.1:18204;
        location / {
            mruby_content_handler_code '
                Nginx::Async.sleep 1000
                Nginx.rputs Nginx::Var.new.server_port
            ';
        }
    }
CONF
  requests: { 'least_time' => [''] * 6 },
}.freeze

MODES = { 'sticky' => STICKY, 'least_time' => LEAST_TIME }.freeze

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

# "STATUS BODY" of the response to GET uri, or "no response"
def request(uri)
  Socket.tcp('127.0.0.1', PORT, connect_timeout: LIMIT) do |sock|
    sock.write("GET #{uri} HTTP/1.0\r\nHost: localhost\r\n\r\n")
    deadline = now + LIMIT
    data = ''.b
    loop do
      remaining = deadline - now
      raise "no end of the response to #{uri} within #{LIMIT} seconds" if remaining <= 0
      next unless IO.select([sock], nil, nil, remaining)

      chunk = sock.read_nonblock(4096, exception: false)
      break if chunk.nil?

      data << chunk unless chunk == :wait_readable
    end
    head, body = data.split("\r\n\r\n", 2)
    head ? "#{head.split(' ')[1]} #{body}" : 'no response'
  end
rescue Errno::ECONNRESET
  'no response'
end

class UpstreamNotify
  def initialize(mode)
    @mode = MODES.fetch(mode)
    @install = ENV.fetch('NGINX_INSTALL_DIR')
    @prefix = File.join(@install, 'upstream_notify', mode) + '/'
    @log = File.join(@install, 'logs', "upstream_notify_#{mode}.error.log")
    @stderr = File.join(@install, 'logs', "upstream_notify_#{mode}.stderr.log")
    @pid = nil
    @result = {}
  end

  def run
    start
    @mode[:requests].each do |block, queries|
      @result[block] = queries.map { |query| request("/#{block}/#{query}") }.join('|')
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

  def configuration
    so = File.join(@install, 'modules', 'ngx_http_mruby_module.so')
    locations = @mode[:requests].keys.map { |b| "        location /#{b}/ {\n            proxy_pass http://#{b}/;\n        }" }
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

      #{@mode[:blocks]}
          server {
              listen 127.0.0.1:#{PORT};
      #{locations.join("\n")}
          }
      }
    CONF
  end

  def start
    ([PORT] + SERVERS).each { |port| raise "port #{port} is already in use" if port_open?(port) }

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

unless MODES.key?(ARGV[0])
  puts "error=unknown mode #{ARGV[0].inspect}"
  exit 1
end

UpstreamNotify.new(ARGV[0]).run

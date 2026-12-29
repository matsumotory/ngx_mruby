#!/usr/bin/env ruby
# A client leaves an 8 MiB changed event in busy. Run with the suite's debug
# build; no TCP port is needed. The write-filter log proves the output was
# passed on (edit_send links it into busy before calling the next filter).
# limit_rate permits only one byte per second, so the block cannot have been
# drained within the bounded wait. A sleep or a successful upstream write
# alone would not establish this state.
#
# The assertion measures resident memory after request cleanup and a full GC.
# These blocks use ngx_alloc, outside both the request pool and mruby's GC:
# Debug.stats and Debug.request_pool cannot count them. Four requests warm the
# allocator; leaking sixteen more 8 MiB blocks exceeds the 32 MiB allowance.
# ASan's freed-block quarantine is disabled only in this private process so
# RSS measures retained memory; leak detection and all access checks stay on.
require 'open3'
require_relative '_private_nginx'

options = ENV['ASAN_OPTIONS'].to_s.split(':').reject { |s| s.start_with?('quarantine_size_mb=') }
ENV['ASAN_OPTIONS'] = (options + ['quarantine_size_mb=0']).join(':')

SIZE = 8 * 1024 * 1024
LIMIT = 30

def wait_busy(what)
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + LIMIT
  loop do
    return if yield
    raise "#{what} timed out" if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
    sleep 0.01
  end
end

def rss(pid)
  output, status = Open3.capture2('ps', '-o', 'rss=', '-p', pid.to_s)
  raise 'cannot read nginx RSS' unless status.success? && output.strip.match?(/\A[0-9]+\z/)
  output.to_i
end

outcome = private_nginx('event_change_busy', <<~CONF) do |nginx, result|
  http {
    log_format completion '$uri';
    access_log completed.log completion;
    server {
      listen unix:busy.sock;
      error_log #{ENV.fetch('NGINX_INSTALL_DIR')}/logs/event_change_busy.debug.log debug;
      location = /gc {
        mruby_content_handler_code 'Nginx::Debug.gc; Nginx.rputs "collected"';
      }
      location /busy/ {
        limit_rate $arg_rate;
        default_type text/event-stream;
        return 200 'event: update\ndata: original\n\n';
        mruby_output_event_filter_code 'Nginx::Filter::Event.new.data = "x" * #{SIZE}' events=update change max_size=16m;
      }
    }
  }
CONF
  debug = File.join(ENV.fetch('NGINX_INSTALL_DIR'), 'logs/event_change_busy.debug.log')
  completed = File.join(nginx.dir, 'completed.log')
  pid = Integer(File.read(File.join(nginx.dir, 'nginx.pid')))
  collect = lambda do
    raw = nginx.exchange(nginx.unix('busy.sock'), "GET /gc HTTP/1.0\r\nHost: localhost\r\n\r\n")
    raise "GC response: #{raw.inspect}" unless raw.start_with?('HTTP/1.1 200') && raw.end_with?('collected')
  end
  probe = nginx.exchange(nginx.unix('busy.sock'), "GET /busy/probe HTTP/1.0\r\nHost: localhost\r\n\r\n")
  head, body = probe.split("\r\n\r\n", 2)
  raise 'changed response differs' unless head.start_with?('HTTP/1.1 200') && body == "event: update\ndata: #{'x' * SIZE}\n\n"
  baseline = nil
  20.times do |n|
    offset = File.size?(debug) || 0
    sock = nginx.unix('busy.sock')
    begin
      sock.setsockopt(Socket::SOL_SOCKET, Socket::SO_RCVBUF, 4096)
      sock.write("GET /busy/#{n}?rate=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
      wait_busy('changed output in the write filter') do
        text = File.binread(debug).byteslice(offset..-1)
        text.scan(/http write filter: l:\d f:\d s:(\d+)/).any? { |size| size[0].to_i >= SIZE }
      end
    ensure
      sock.close
    end
    wait_busy('request completion') { File.exist?(completed) && File.readlines(completed).include?("/busy/#{n}\n") }
    collect.call
    baseline = rss(pid) if n == 3
  end
  growth = rss(pid) - baseline
  result['busy_cleanup'] = growth <= 32 * 1024 ? 'ok' : "RSS grew #{growth} KiB; limit 32768 KiB"
end

exit 1 unless outcome['busy_cleanup'] == 'ok' && outcome['exit'] == 'exited 0' && !outcome['error'] && !outcome['sanitizer']

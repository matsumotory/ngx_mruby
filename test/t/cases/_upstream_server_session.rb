#!/usr/bin/env ruby
# The client and the two upstream servers of
# test/t/cases/stream_upstream_server_session.rb. It runs with CRuby, so that
# one process keeps a session open while it starts another.
#
# Usage: ruby test/t/cases/_upstream_server_session.rb
#
# The upstream servers "one" (127.0.0.1:18351) and "two" (127.0.0.1:18352)
# read a line, send their name and close the connection. For the line "hold"
# they wait until the client side asks for it. The sessions go to the servers
# of test/conf/conf.d/stream/60-upstream-server-session.conf (18345 to 18348).
#
# It prints one "key=value" line for each observation, with the names of the
# servers in place of their addresses, and "error=..." when a step failed:
#   other           a session that sets "two" while "wait" waits
#   wait            a session that sets "one" and waits before nginx connects
#   wait_read       the server that this session read after the wait
#   unset_one, unset_two   a session that sets no server, after one that set
#                   "one", and after one that set "two"
#   logged_set      $upstream_addr in the access log of a session that set
#                   "one" and ended after another session had set "two"
#   logged_unset    the same for a session that set no server and went to "one"

require 'socket'

LIMIT = 30 # seconds for each step; it only bounds a run that already fails
SERVERS = { 'one' => 18351, 'two' => 18352 }.freeze
LOGS = File.join(ENV.fetch('NGINX_INSTALL_DIR'), 'logs')
ACCESS_LOG = File.join(LOGS, 'upstream_server_session.log')
ERROR_LOG = File.join(LOGS, 'error.log')

def now
  Process.clock_gettime(Process::CLOCK_MONOTONIC)
end

# Calls the block until it returns something.
def wait_for(what)
  deadline = now + LIMIT
  loop do
    found = yield
    return found if found
    raise "no #{what} in time" if now > deadline

    sleep 0.01
  end
end

class Upstream
  def initialize(name, port)
    @name = name
    @server = TCPServer.new('127.0.0.1', port)
    @held = Queue.new
    @release = Queue.new
    Thread.new do
      loop do
        sock = @server.accept
        Thread.new { serve(sock) }
      end
    end
  end

  def serve(sock)
    if sock.gets.to_s.chomp == 'hold'
      @held << true
      @release.pop
    end
    sock.write(@name)
  rescue SystemCallError
    nil
  ensure
    sock.close
  end

  def wait_held
    wait_for("session to hold at #{@name}") { @held.pop unless @held.empty? }
  end

  def release
    @release << true
  end
end

def open_session(port, line)
  sock = Socket.tcp('127.0.0.1', port, connect_timeout: LIMIT)
  sock.write("#{line}\n")
  sock
end

def finish(sock)
  data = ''.b
  deadline = now + LIMIT
  loop do
    remaining = deadline - now
    raise 'the session did not end in time' if remaining <= 0 || !IO.select([sock], nil, nil, remaining)

    data << sock.readpartial(4096)
  end
rescue EOFError
  sock.close
  data
end

def session(port)
  finish(open_session(port, 'go'))
end

def names(text)
  SERVERS.each { |name, port| text = text.gsub("127.0.0.1:#{port}", name) }
  text
end

# The first match of the pattern in what the log got since offset.
def logged(path, offset, pattern)
  wait_for("line in #{File.basename(path)}") do
    File.exist?(path) && File.binread(path, nil, offset).to_s[pattern, 1]
  end
end

def size(path)
  File.exist?(path) ? File.size(path) : 0
end

def report(key, value)
  puts "#{key}=#{value}"
end

# The server in the access log for a session through port that goes to "one"
# and ends after another session has set "two".
def logged_server(servers, port)
  offset = size(ACCESS_LOG)
  held = open_session(port, 'hold')
  servers['one'].wait_held
  session(18346)
  servers['one'].release
  finish(held)
  names(logged(ACCESS_LOG, offset, /^#{port} (.*)\n/))
end

begin
  servers = SERVERS.to_h { |name, port| [name, Upstream.new(name, port)] }

  offset = size(ERROR_LOG)
  waiting = open_session(18345, 'go')
  sleep 0.2
  report 'other', session(18346)
  report 'wait', finish(waiting)
  report 'wait_read', names(logged(ERROR_LOG, offset, /upstream server session: read (\S+) end/))

  session(18348)
  report 'unset_one', session(18347)
  session(18346)
  report 'unset_two', session(18347)

  report 'logged_set', logged_server(servers, 18348)
  session(18348)
  report 'logged_unset', logged_server(servers, 18347)
rescue StandardError => e
  report 'error', "#{e.class}: #{e.message}".tr("\n", ' ')
end

# UDP sessions whose code waits while nginx reloads its configuration, in an
# independent nginx, run with CRuby. Ports 12393-12396, as
# _udp_wait_session.rb: the cases run one after another.
#
# The code of a session waits until a file exists, so the order of the steps
# does not depend on the length of a wait. The two parts print one JSON
# object each, under the keys "one" and "two":
#   one  one worker, one reload. In the worker that shuts down, a UDP session
#        with a "return", a UDP session with a proxy_pass and TCP sessions
#        wait. The TCP sessions go on first and open their connections to the
#        upstream, then the UDP sessions go on.
#   two  two workers, reuseport, two reloads: UDP sessions of three
#        generations of workers go on at the same time. The code ends with
#        Nginx::Stream::DECLINED, Nginx::Stream::OK or the status 403.
require 'socket'
require 'timeout'
require 'json'
require 'tmpdir'

INSTALL = File.expand_path(ENV.fetch('NGINX_INSTALL_DIR'))
MODULE_PATH = File.join(INSTALL, 'modules/ngx_http_mruby_module.so')
HEAD = File.exist?(MODULE_PATH) ? "load_module #{MODULE_PATH};\n" : ''
# the upper bound of one wait, which counts only when a step does not happen
LIMIT = Float(ENV['NGINX_HEATTIME'] || 60)
TCP_SESSIONS = 8

class ReloadNginx
  attr_reader :prefix

  def initialize(name, workers, servers)
    @prefix = Dir.mktmpdir("udp-reload-#{name}-", File.join(INSTALL, 'logs'))
    # the workers, which run as another user when nginx starts as root, look
    # for the files of go
    File.chmod(0o755, @prefix)
    @conf = File.join(@prefix, 'nginx.conf')
    @pid = nil
    File.write(@conf, HEAD + <<~CONF)
      daemon off;
      master_process on;
      worker_processes #{workers};
      pid #{@prefix}/nginx.pid;
      error_log #{@prefix}/error.log notice;
      events { worker_connections 64; }
      stream {
        log_format session '$server_port $protocol $status $bytes_sent $upstream_addr';
        access_log #{@prefix}/access.log session;
        #{servers.gsub('PREFIX', @prefix)}
      }
    CONF
  end

  def read(name)
    path = File.join(@prefix, name)
    File.exist?(path) ? File.read(path) : ''
  end

  def go(name)
    File.write(File.join(@prefix, name), '')
  end

  def wait_until(what)
    Timeout.timeout(LIMIT) { sleep 0.01 until yield }
  rescue Timeout::Error
    raise "#{what}: not within #{LIMIT} seconds"
  end

  def wait_log(text, count)
    wait_until("#{count} times #{text}") { read('error.log').scan(text).length >= count }
  end

  # How often the code of the sessions logged the text. nginx also writes the
  # code itself to error.log, without the "while" of a session.
  def logged(text)
    read('error.log').scan("#{text} while ").length
  end

  def wait_code(text, count)
    wait_until("#{count} times #{text}") { logged(text) >= count }
  end

  def wait_sessions(count)
    wait_until("#{count} sessions in access.log") { read('access.log').lines.length >= count }
  end

  # Under NGINX_RUNNER, as test/t/cases/_workers.rb runs its nginx.
  def start(workers)
    runner = ENV['NGINX_RUNNER'].to_s.split
    runner = [] if runner == ['exec']
    @pid = Process.spawn(*runner, File.join(INSTALL, 'sbin/nginx'), '-p', "#{@prefix}/", '-c', @conf,
                         '-e', File.join(@prefix, 'error.log'),
                         out: File.join(@prefix, 'stdout.log'), err: File.join(@prefix, 'stderr.log'))
    wait_log('start worker process ', workers)
  end

  # Returns when every worker of the generations before has begun to shut down.
  def reload(ending)
    Process.kill('HUP', @pid)
    wait_log('gracefully shutting down', ending)
  end

  def wait_exits(count)
    wait_until("#{count} workers exited") { read('error.log').scan(/worker process \d+ exited/).length >= count }
  end

  # The exit statuses of the workers and of the master, and the lines of
  # error.log at the level error or above.
  def stop
    Process.kill('QUIT', @pid)
    status = nil
    Timeout.timeout(LIMIT) { _, status = Process.waitpid2(@pid) }
    @pid = nil
    { 'worker_exits' => read('error.log').scan(/worker process \d+ (exited .*)$/).flatten.uniq,
      'exit_status' => status.exitstatus,
      'errors' => read('error.log').lines.grep(/\[(alert|emerg|crit|error)\]/).map { |line| line.strip[0, 300] } }
  end

  def kill
    return unless @pid

    Process.kill('TERM', @pid) rescue nil
    Timeout.timeout(3) { Process.waitpid(@pid) } rescue nil
  end
end

def udp(port, payload)
  socket = UDPSocket.new
  socket.connect('127.0.0.1', port)
  socket.send(payload, 0)
  socket
end

# What a UDP client received. Its session has ended when this is called.
def received(socket)
  IO.select([socket], nil, nil, 0.2) ? socket.recv(1024) : 'nothing'
rescue Errno::ECONNREFUSED
  'refused'
end

def one_worker
  nginx = ReloadNginx.new('one', 1, <<~CONF)
    server {
      listen 127.0.0.1:12393 udp;
      mruby_stream_code '
        Nginx::Stream.log Nginx::Stream::LOG_NOTICE, "return started"
        Nginx::Stream::Async.sleep 10 until File.exist? "PREFIX/go-udp"
        Nginx::Stream.log Nginx::Stream::LOG_NOTICE, "return resumed"
      ';
      return "text of the UDP session";
    }
    server {
      listen 127.0.0.1:12394 udp;
      mruby_stream_code '
        Nginx::Stream.log Nginx::Stream::LOG_NOTICE, "proxy started"
        Nginx::Stream::Async.sleep 10 until File.exist? "PREFIX/go-udp"
        Nginx::Stream.log Nginx::Stream::LOG_NOTICE, "proxy resumed"
      ';
      proxy_pass 127.0.0.1:12396;
      proxy_timeout 1s;
    }
    server {
      listen 127.0.0.1:12395;
      mruby_stream_code '
        Nginx::Stream.log Nginx::Stream::LOG_NOTICE, "tcp started"
        Nginx::Stream::Async.sleep 10 until File.exist? "PREFIX/go-tcp"
      ';
      proxy_pass 127.0.0.1:12396;
    }
  CONF
  result = {}
  sockets = []
  sockets << (udp_upstream = UDPSocket.new)
  udp_upstream.bind('127.0.0.1', 12396)
  sockets << (tcp_upstream = TCPServer.new('127.0.0.1', 12396))
  nginx.start(1)

  sockets << (waiting = udp(12393, 'waiting'))
  nginx.wait_code('return started', 1)
  sockets << (proxied = udp(12394, 'proxied'))
  nginx.wait_code('proxy started', 1)
  clients = Array.new(TCP_SESSIONS) do |i|
    client = TCPSocket.new('127.0.0.1', 12395)
    client.write("request #{i}\n")
    client
  end
  sockets.concat(clients)
  nginx.wait_code('tcp started', TCP_SESSIONS)

  nginx.reload(1)
  nginx.go('go-tcp')
  upstreams = Array.new(TCP_SESSIONS) do
    raise 'no connection to the upstream' unless IO.select([tcp_upstream], nil, nil, LIMIT)

    tcp_upstream.accept
  end
  sockets.concat(upstreams)
  requests = upstreams.map { |upstream| Timeout.timeout(LIMIT) { upstream.gets } }

  # a session of the new worker, whose listening sockets are open
  sockets << (after = udp(12393, 'after'))
  nginx.wait_code('return started', 2)
  nginx.go('go-udp')
  nginx.wait_sessions(3)
  result['resumed'] = ['return resumed', 'proxy resumed'].map { |text| nginx.logged(text) }

  upstreams.each_with_index do |upstream, i|
    upstream.write("reply to #{requests[i]}")
    upstream.close_write
  end
  # everything that the TCP sessions carried, in both directions
  result['tcp_replies'] = clients.map { |client| Timeout.timeout(LIMIT) { client.read } }
  result['tcp_requests'] = requests.zip(upstreams).map do |line, upstream|
    line + Timeout.timeout(LIMIT) { upstream.read }
  end.sort

  nginx.wait_exits(1)
  result['waiting'] = received(waiting)
  result['proxied'] = received(proxied)
  result['proxied_to_upstream'] = received(udp_upstream)
  result['after'] = received(after)
  result['sessions'] = nginx.read('access.log').lines.map(&:chomp).grep(/UDP/).sort
  result.merge(nginx.stop)
rescue StandardError => e
  (result || {}).merge('error' => "#{e.class}: #{e.message}")
ensure
  nginx&.kill
  sockets&.each(&:close)
end

def two_workers
  # Nginx::Stream::OK goes on to the next phase as well
  nginx = ReloadNginx.new('two', 2, <<~CONF)
    server {
      listen 127.0.0.1:12393 udp reuseport;
      mruby_stream_code '
        Nginx::Stream.log Nginx::Stream::LOG_NOTICE, "session started"
        Nginx::Stream::Async.sleep 10 until File.exist? "PREFIX/go"
      ';
      return "declined";
    }
    server {
      listen 127.0.0.1:12394 udp;
      mruby_stream_code '
        Nginx::Stream.log Nginx::Stream::LOG_NOTICE, "session started"
        Nginx::Stream::Async.sleep 10 until File.exist? "PREFIX/go"
        Nginx::Stream::Connection.stream_status = Nginx::Stream::OK
      ';
      return "ok";
    }
    server {
      listen 127.0.0.1:12395 udp;
      mruby_stream_code '
        Nginx::Stream.log Nginx::Stream::LOG_NOTICE, "session started"
        Nginx::Stream::Async.sleep 10 until File.exist? "PREFIX/go"
        Nginx::Stream::Connection.stream_status = 403
      ';
      return "not reached";
    }
  CONF
  result = {}
  generations = []
  nginx.start(2)
  3.times do |generation|
    nginx.reload(generation * 2) if generation > 0
    generations << Array.new(9) { |i| udp([12393, 12394, 12395][i % 3], "session #{i}") }
    nginx.wait_code('session started', (generation + 1) * 9)
  end
  nginx.go('go')
  nginx.wait_sessions(27)
  nginx.wait_exits(4)
  result['received'] = generations.map { |sockets| sockets.map { |socket| received(socket) }.uniq }
  result['sessions'] = nginx.read('access.log').lines.map(&:chomp).tally
  result.merge(nginx.stop)
rescue StandardError => e
  (result || {}).merge('error' => "#{e.class}: #{e.message}")
ensure
  nginx&.kill
  generations&.flatten&.each(&:close)
end

puts JSON.generate('one' => one_worker, 'two' => two_workers)

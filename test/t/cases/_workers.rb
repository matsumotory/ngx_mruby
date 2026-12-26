#!/usr/bin/env ruby
# Runs nginx with a master process and worker processes, reloads it, sends it
# requests, stops it, and prints what it observed. The test nginx of test.sh
# is a single process (master_process off), so a case runs this file as a
# process of its own, as other cases run test/t/cases/_second_instance.rb.
#
# Usage: ruby test/t/cases/_workers.rb failed_reload|upstream_exiting|stream_init
#
# NGINX_INSTALL_DIR names the nginx that test.sh installed. The nginx of a
# mode uses the prefix NGINX_INSTALL_DIR/workers/MODE/ and the configuration
# test/conf/workers/MODE.conf. It writes its error log to
# NGINX_INSTALL_DIR/logs/workers_MODE.error.log, and its standard output and
# error to logs/workers_MODE.stderr.log, where the sanitizer check of CI
# reads them. It runs under NGINX_RUNNER when that is set and not "exec", as
# the test nginx does: valgrind follows the fork of each worker, and with
# "%p" in --log-file each process gets a log of its own.
#
# failed_reload: one worker. For each configuration of FAILED_RELOADS, which
#   nginx cannot take, the script sends SIGHUP to the master, waits for the
#   error, ends the worker with SIGTERM, and sends the requests of
#   FAILED_RELOAD_REQUESTS to the worker that the master starts in its place
#   for the configuration that it keeps.
# upstream_exiting: one worker. The script is the upstream of a block with
#   mruby_upstream_keepalive. It answers two requests, sends SIGQUIT to the
#   master when it has the third one, answers that once the worker is ending,
#   and keeps its connection open until nginx closes it.
# stream_init: one worker. The code of mruby_stream_init_code logs a line with
#   the generation of its configuration. For each configuration of
#   STREAM_INIT_RELOADS, which nginx cannot take, the script does the same as
#   for failed_reload, with a stream session in place of the requests. Then it
#   writes a configuration that nginx takes, reloads nginx with
#   "nginx -s reload", and opens a session of the new worker.
#
# The script prints one "key=value" line for each observation. The keys:
#   workers         the pids of the workers after the start, joined by ","
#   response STAGE NAME  failed_reload: what nginx sent for the request NAME,
#                   encoded as hex. STAGE is "start" or the name of the
#                   configuration that the last reload could not take
#   worker STAGE    failed_reload and stream_init: the pid of the worker that
#                   answered
#   reload_error    failed_reload and stream_init: the first line that each
#                   failed reload wrote to the error log at the level error or
#                   above
#   session STAGE   stream_init: the bytes of a stream session. STAGE is
#                   "start", the name of the configuration that the last
#                   reload could not take, or "taken"
#   session_init STAGE  stream_init: the generation that the code of the
#                   session read from the state that the init code left
#   init_runs       stream_init: the generations whose init code ran, in
#                   order, joined by ","
#   signal          stream_init: the exit status and the output of
#                   "nginx -s reload", joined by "|"
#   connection      upstream_exiting: for each request before SIGQUIT, on
#                   which connection of nginx it came: "1" for the first one
#   response        upstream_exiting: what nginx sent for the third request,
#                   encoded as hex
#   alert           upstream_exiting: each line of the error log at the level
#                   alert
#   exit            how the stop went: "master exited N; M of K workers
#                   ended", K counting the workers of every generation
#   sanitizer       the first sanitizer line of the error log or of the
#                   stderr log, when there is one
#   valgrind        under valgrind with "%p" in --log-file, once for the
#                   master and once for each worker: "PID:N", N the errors
#                   that its ERROR SUMMARY counts, or "PID:no summary"
#   seconds         the time of the whole run
#   error           only when a step failed; the keys of the later steps are
#                   then missing

require 'socket'
require 'fileutils'

# The upper bound, in seconds, of each wait. A wait ends as soon as its
# condition holds, so the bound counts only when nginx hangs. Under valgrind
# a start or a reload takes a few seconds ("Waiting for nginx to listen" in
# docs/test/README.md has the times of the test nginx).
LIMIT = Float(ENV['NGINX_HEATTIME'] || 60)

MODES = {
  'failed_reload' => { workers: 1, http: [18369], stream: [] },
  'upstream_exiting' => { workers: 1, http: [18369], stream: [] },
  'stream_init' => { workers: 1, http: [18369], stream: [12357] },
}.freeze

ERROR_LEVEL = /\[(error|crit|alert|emerg)\]/.freeze
SANITIZER = /ERROR: (AddressSanitizer|LeakSanitizer)|runtime error:|SUMMARY: (AddressSanitizer|UndefinedBehaviorSanitizer)/.freeze

def now
  Process.clock_gettime(Process::CLOCK_MONOTONIC)
end

def out(key, value)
  puts "#{key}=#{value.to_s.gsub("\n", '\\n')}"
  $stdout.flush
end

# Calls the block every 0.05 seconds until it returns a true value, and
# returns that value; fails after LIMIT seconds.
def wait_until(what)
  deadline = now + LIMIT
  loop do
    value = yield
    return value if value
    raise "#{what}: not within #{LIMIT} seconds" if now > deadline

    sleep 0.05
  end
end

def port_open?(port)
  TCPSocket.new('127.0.0.1', port).close
  true
rescue Errno::ECONNREFUSED
  false
end

def read_until_close(sock)
  deadline = now + LIMIT
  data = ''.b
  loop do
    remaining = deadline - now
    raise "no close from nginx within #{LIMIT} seconds" if remaining <= 0
    next unless IO.select([sock], nil, nil, remaining)

    chunk = sock.read_nonblock(4096, exception: false)
    return data if chunk.nil?
    next if chunk == :wait_readable

    data << chunk
  end
end

# One TCP connection: sends the payload and reads until nginx closes.
def exchange(port, payload = '')
  Socket.tcp('127.0.0.1', port, connect_timeout: LIMIT) do |sock|
    sock.write(payload) unless payload.empty?
    read_until_close(sock)
  end
end

# pid => parent pid, state and command line, for every process.
def processes
  `ps -A -ww -o pid= -o ppid= -o stat= -o args=`.split("\n").each_with_object({}) do |line, all|
    pid, ppid, stat, args = line.strip.split(/\s+/, 4)
    all[pid.to_i] = { ppid: ppid.to_i, stat: stat.to_s, args: args.to_s }
  end
end

class WorkersNginx
  attr_reader :pid, :template

  def initialize(mode)
    @spec = MODES.fetch(mode)
    @install = ENV.fetch('NGINX_INSTALL_DIR')
    @prefix = File.join(@install, 'workers', mode) + '/'
    @conf = File.join(@prefix, 'nginx.conf')
    @template = File.read(File.expand_path("../../conf/workers/#{mode}.conf", __dir__))
    @error_log = File.join(@install, 'logs', "workers_#{mode}.error.log")
    @stderr_log = File.join(@install, 'logs', "workers_#{mode}.stderr.log")
    @pid = nil
    @status = nil
    @seen = [] # every worker pid seen, of every generation
    @children = [] # and those of the other processes of the master
  end

  def prefix_path(name)
    File.join(@prefix, name)
  end

  # template is what follows the events block: the configuration of the mode,
  # or another one.
  def write_conf(generation, template = @template)
    body = template.gsub('__GENERATION__', generation.to_s).gsub('__PREFIX__', @prefix)
    body = body.gsub('__NGINX_KEEPALIVE_OFF__') { nginx_keepalive_off }
    mruby = File.join(@install, 'modules', 'ngx_http_mruby_module.so')
    File.write(@conf, [
      File.exist?(mruby) ? "load_module #{mruby};" : '',
      'daemon off;',
      'master_process on;',
      "worker_processes #{@spec[:workers]};",
      # A master that runs as root (in a container) starts its workers as
      # nobody, who may not read the files of the prefix.
      Process.euid.zero? ? 'user root;' : '',
      "pid #{prefix_path('nginx.pid')};",
      "error_log #{@error_log} notice;",
      "events { worker_connections #{@spec[:connections] || 64}; }",
      body,
    ].join("\n"))
  end

  # nginx 1.29.7 and later keep the connections to an upstream themselves unless
  # the block has "keepalive 0", which the versions before it do not accept.
  def nginx_keepalive_off
    version = `#{File.join(@install, 'sbin', 'nginx')} -v 2>&1`[%r{nginx/([\d.]+)}, 1]
    Gem::Version.new(version) >= Gem::Version.new('1.29.7') ? 'keepalive 0;' : ''
  end

  # Starts nginx and waits until it listens on the http ports and the master
  # runs all its workers. The block runs after the prefix is made.
  def start(generation = 1)
    (@spec[:http] + @spec[:stream]).each do |port|
      raise "port #{port} is already in use" if port_open?(port)
    end
    FileUtils.rm_rf(@prefix)
    FileUtils.mkdir_p(@prefix)
    [@error_log, @stderr_log].each { |f| File.write(f, '') }
    yield if block_given?
    write_conf(generation)
    runner = ENV['NGINX_RUNNER'].to_s.split
    runner = [] if runner == ['exec']
    @pid = Process.spawn(*runner, File.join(@install, 'sbin', 'nginx'),
                         '-p', @prefix, '-c', @conf, '-e', @error_log,
                         out: [@stderr_log, 'a'], err: [@stderr_log, 'a'])
    # Only the http ports are probed: a connection to a stream port runs the
    # session code of its server.
    wait_until("nginx (pid #{@pid}) to listen on #{@spec[:http].join(', ')}") do
      check_running
      @spec[:http].all? { |port| port_open?(port) }
    end
    wait_until("the #{@spec[:workers]} workers of nginx (pid #{@pid})") do
      check_running
      workers.size == @spec[:workers]
    end
    workers
  end

  def check_running
    return unless Process.waitpid(@pid, Process::WNOHANG)

    @status = $?
    raise "nginx #{describe(@status)}; see #{@error_log} and #{@stderr_log}"
  end

  def describe(status)
    status.signaled? ? "ended by signal #{status.termsig}" : "exited #{status.exitstatus}"
  end

  # The workers that the master runs now, sorted. Each is added to @seen. Only
  # the processes that the error log names as workers count: with
  # proxy_cache_path the master also runs the cache manager and the cache
  # loader.
  def workers
    children = processes.select { |_, p| p[:ppid] == @pid && !p[:stat].start_with?('Z') }.keys.sort
    pids = children & log.map { |l| l[/: start worker process (\d+)$/, 1].to_i }
    @children |= children
    @seen |= pids
    pids
  end

  def pid_file
    File.read(prefix_path('nginx.pid')).strip.to_i
  end

  # The master named by the pid file, when that is the process that this
  # script started; otherwise the pid that it started. Only that process
  # gets a signal.
  def master
    pid_file == @pid ? pid_file : @pid
  rescue StandardError
    @pid
  end

  def reload(generation, template = @template)
    write_conf(generation, template)
    Process.kill(:HUP, master)
  end

  # Reloads nginx with the configuration of the generation as an operator does,
  # with another nginx process that sends the signal. It returns the exit
  # status and the output of that process. The process exits without freeing
  # what it allocated, so in a build with AddressSanitizer the leak detection
  # is off for it, as nginx_t in _prelude.rb does.
  def reload_by_command(generation)
    write_conf(generation)
    env = { 'ASAN_OPTIONS' => [ENV['ASAN_OPTIONS'], 'detect_leaks=0'].compact.join(':') }
    command = [File.join(@install, 'sbin', 'nginx'), '-p', @prefix, '-c', @conf, '-e', @error_log, '-s', 'reload']
    output = IO.popen(env, command, err: %i[child out], &:read)
    "#{$?.exitstatus}|#{output.strip}"
  end

  # Ends the workers and waits for those that the master starts in their place:
  # it starts another worker for one that ends without being told to by the
  # master, whatever its exit status is, except 2.
  def replace_workers(what)
    old = workers
    old.each { |pid| kill(:TERM, pid) }
    wait_until("the worker after #{what}") do
      check_running
      current = workers
      current.size == @spec[:workers] && (current & old).empty?
    end
  end

  def kill(signal, pid)
    Process.kill(signal, pid)
  rescue Errno::ESRCH
    nil
  end

  def log
    File.exist?(@error_log) ? File.read(@error_log).split("\n") : []
  end

  # A worker counts as running while its pid runs a process whose command
  # line names nginx ("nginx: worker process", or the path of sbin/nginx
  # under valgrind) and that has not ended.
  def alive?(pid)
    p = processes[pid]
    !p.nil? && !p[:stat].start_with?('Z') && p[:args].include?('nginx')
  end

  # Sends SIGTERM to the master that the pid file names and waits until it
  # and every worker that it ran have ended. The master sends its workers the
  # command to terminate and collects them before it exits. It waits for
  # signals with sigsuspend(), so a signal cannot arrive unseen, as it can
  # for a single process ("Stopping nginx" in docs/test/README.md). After
  # LIMIT seconds the master and the workers that still run get SIGKILL, and
  # so do the workers of a master that ended without a signal of this script.
  def stop
    if @status
      workers_ended(now)
      return "nginx had ended: #{describe(@status)}"
    end

    workers
    kill(:TERM, master)
    deadline = now + LIMIT
    loop do
      if Process.waitpid(@pid, Process::WNOHANG)
        @status = $?
        return "master #{describe(@status)}; #{workers_ended(deadline)} of #{@seen.size} workers ended"
      end
      if now > deadline
        ([@pid] + @children).each { |p| kill(:KILL, p) if alive?(p) }
        Process.waitpid(@pid)
        @status = $?
        return "killed after #{LIMIT} seconds"
      end
      sleep 0.05
    end
  end

  def workers_ended(deadline)
    loop do
      left = @seen.select { |p| alive?(p) }
      return @seen.size if left.empty?

      if now > deadline
        left.each { |p| kill(:KILL, p) }
        return @seen.size - left.size
      end
      sleep 0.05
    end
  ensure
    # no process that was seen of a master that was killed is left behind; a
    # master that ended by itself has waited for all its processes
    (@children - @seen).each { |p| kill(:KILL, p) if alive?(p) } unless @status&.success?
  end

  def collect
    [@error_log, @stderr_log].each do |path|
      next unless File.exist?(path)

      line = File.read(path).split("\n").find { |l| l =~ SANITIZER }
      next unless line

      out 'sanitizer', "#{File.basename(path)}: #{line.strip}"
      break
    end
    valgrind_summaries
  end

  def valgrind_summaries
    m = ENV['NGINX_RUNNER'].to_s.match(/--log-file=(\S*%p\S*)/)
    return unless m && @pid

    ([@pid] + @seen).each do |p|
      path = m[1].gsub('%p', p.to_s)
      line = File.exist?(path) ? File.read(path).split("\n").grep(/== ERROR SUMMARY: /).last : nil
      out 'valgrind', line ? "#{p}:#{line[/ERROR SUMMARY: (\d+) errors/, 1]}" : "#{p}:no summary"
    end
  end
end

# The configurations that a reload cannot take. None uses an mruby output body
# filter, which the configuration that the nginx started with does.
FAILED_RELOADS = {
  # nginx has read the http {} block when it finds the error
  'after_http' => "http { access_log off; server { listen 127.0.0.1:18369; } }\nno_such_directive on;\n",
  # the same, behind a block that uses an mruby output header filter
  'header_only' => 'http { access_log off; server { listen 127.0.0.1:18369; ' \
                   "mruby_output_header_filter_code '1'; } }\nno_such_directive on;\n",
  # the charset module of nginx, whose filters come before those of ngx_mruby,
  # finds no charset_map for the two charsets when nginx makes the lists
  'charset_map' => 'http { access_log off; charset koi8-r; source_charset windows-1251; ' \
                   "server { listen 127.0.0.1:18369; } }\n",
  # mruby_init runs while nginx makes the lists of the output filters
  'init_raises' => "http { access_log off; mruby_init_code 'raise %(no init)'; server { listen 127.0.0.1:18369; } }\n",
}.freeze

FAILED_RELOAD_REQUESTS = {
  'masked' => "GET /masked.txt HTTP/1.1\r\n",
  'marked' => "GET /marked.txt HTTP/1.1\r\n",
  # nginx's own filters answer these
  'range' => "GET /plain.txt HTTP/1.1\r\nRange: bytes=3-6\r\n",
  'not_modified' => "GET /plain.txt HTTP/1.1\r\nIf-Modified-Since: Tue, 19 Jan 2038 03:14:07 GMT\r\n",
}.freeze

def run_failed_reload(nginx)
  port = MODES['failed_reload'][:http][0]
  answers = lambda do |stage|
    out "worker #{stage}", nginx.workers.join(',')
    FAILED_RELOAD_REQUESTS.each do |name, request|
      raw = exchange(port, "#{request}Host: localhost\r\nConnection: close\r\n\r\n")
      out "response #{stage} #{name}", raw.unpack1('H*')
    end
  end

  workers = nginx.start do
    FileUtils.mkdir_p(nginx.prefix_path('html'))
    %w[masked marked plain].each { |name| File.write(nginx.prefix_path("html/#{name}.txt"), "id=1234\n") }
  end
  out 'workers', workers.join(',')
  answers.call('start')

  FAILED_RELOADS.each_with_index do |(name, template), i|
    before = nginx.log.grep(ERROR_LEVEL).size
    nginx.reload(i + 2, template)
    out 'reload_error', wait_until("the reload #{name} to fail") { nginx.log.grep(ERROR_LEVEL)[before] }
    nginx.replace_workers("the reload #{name}")
    answers.call(name)
  end
end

# The head of the next request that nginx sends on a connection to the helper.
def read_request(sock)
  data = ''.b
  until data.include?("\r\n\r\n")
    raise "no request from nginx within #{LIMIT} seconds" unless IO.select([sock], nil, nil, LIMIT)

    data << sock.readpartial(4096)
  end
end

def run_upstream_exiting(nginx)
  port = MODES['upstream_exiting'][:http][0]
  request = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
  answer = "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nupstream"
  server = TCPServer.new('127.0.0.1', 18204)
  out 'workers', nginx.start.join(',')

  connections = []
  receive = lambda do
    raise "no request from nginx within #{LIMIT} seconds" unless IO.select([server] + connections, nil, nil, LIMIT)

    new = server.accept_nonblock(exception: false)
    connections << new unless new == :wait_readable
    read_request(connections.last)
  end

  2.times do
    client = Thread.new { exchange(port, request) }
    receive.call
    out 'connection', connections.size
    connections.last.write(answer)
    client.value
  end

  client = Thread.new { exchange(port, request) }
  receive.call
  nginx.kill(:QUIT, nginx.master)
  # nginx writes the line and sets ngx_exiting before it waits for events again
  wait_until('the worker to end') { nginx.log.grep(/: gracefully shutting down$/).any? }
  connections.last.write(answer)
  out 'response', client.value.unpack1('H*')
  read_until_close(connections.last)
  wait_until('the end of the worker') { nginx.log.grep(/: worker process \d+ exited/).any? }
  nginx.log.grep(/\[alert\]/).each { |line| out 'alert', line }
end

# The configurations that a reload cannot take, made from the one that the
# nginx started with.
STREAM_INIT_RELOADS = {
  # the init code raises
  'init_raises' => lambda do |template|
    template.sub('$stream_init_generation = ', 'raise "no stream init"; $stream_init_generation = ')
  end,
  # nginx has read the stream {} block when it finds the error
  'after_stream' => ->(template) { "#{template}\nno_such_directive on;\n" },
}.freeze

def run_stream_init(nginx)
  port = MODES['stream_init'][:stream][0]
  session = lambda do |stage|
    out "worker #{stage}", nginx.workers.join(',')
    out "session #{stage}", exchange(port)
    out "session_init #{stage}", nginx.log.map { |l| l[/stream session: generation (\d*);/, 1] }.compact.last
  end

  out 'workers', nginx.start.join(',')
  session.call('start')

  STREAM_INIT_RELOADS.each_with_index do |(name, change), i|
    before = nginx.log.grep(ERROR_LEVEL).size
    nginx.reload(i + 2, change.call(nginx.template))
    out 'reload_error', wait_until("the reload #{name} to fail") { nginx.log.grep(ERROR_LEVEL)[before] }
    nginx.replace_workers("the reload #{name}")
    session.call(name)
  end

  old = nginx.workers
  out 'signal', nginx.reload_by_command(STREAM_INIT_RELOADS.size + 2)
  wait_until('the worker of the configuration that nginx takes') do
    nginx.check_running
    current = nginx.workers
    current.size == 1 && (current & old).empty?
  end
  session.call('taken')
ensure
  out 'init_runs', nginx.log.map { |l| l[/#\d+: stream init ran: generation (\d+);$/, 1] }.compact.join(',')
end

mode = ARGV[0]
unless MODES.key?(mode)
  out 'error', "unknown mode #{mode.inspect}"
  exit 1
end

started_at = now
nginx = WorkersNginx.new(mode)
begin
  case mode
  when 'failed_reload' then run_failed_reload(nginx)
  when 'upstream_exiting' then run_upstream_exiting(nginx)
  when 'stream_init' then run_stream_init(nginx)
  end
rescue StandardError => e
  out 'error', "#{e.class}: #{e.message}"
ensure
  out 'exit', nginx.stop if nginx.pid
  nginx.collect
  out 'seconds', format('%.2f', now - started_at)
end

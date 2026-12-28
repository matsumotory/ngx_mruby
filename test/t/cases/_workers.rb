#!/usr/bin/env ruby
# Runs nginx with a master process and several worker processes, sends it
# requests, reloads it, stops it, and prints what it observed. The test nginx
# of test.sh is a single process (master_process off), so
# test/t/cases/workers.rb runs this file as a process of its own, as other
# cases run test/t/cases/_second_instance.rb (see "Several workers and
# reloads" in docs/test/README.md).
#
# Usage: ruby test/t/cases/_workers.rb isolation|reload|shutdown|shared_dict|first_byte|agent_reference|mcp_limit|mcp_pin|signature|remote_keys|content_length|failed_reload|upstream_exiting|stream_init
#
# NGINX_INSTALL_DIR names the nginx that test.sh installed. The nginx of a
# mode uses the prefix NGINX_INSTALL_DIR/workers/MODE/ and the configuration
# test/conf/workers/MODE.conf of the copy of the suite that test.sh runs, in
# which TEST_SH_PORT_OFFSET has moved the ports. It writes its error log to
# NGINX_INSTALL_DIR/logs/workers_MODE.error.log, and its standard output and
# error to logs/workers_MODE.stderr.log, where the sanitizer check of CI
# reads them. It runs under NGINX_RUNNER when that is set and not "exec", as
# the test nginx does: valgrind follows the fork of each worker, and with
# "%p" in --log-file each process gets a log of its own.
#
# isolation: four workers. The script sends requests to /worker, one per
#   connection, until every worker has answered at least twice (at most 200
#   requests).
# reload: two workers. The script starts a request to /sleep and a stream
#   session, whose handlers sleep until the file "release" exists, writes
#   the configuration of generation 2 and a new script.rb, sends SIGHUP to
#   the master, waits until generation 2 answers and every old worker has
#   logged "gracefully shutting down", then writes "release" and reads the
#   answers of the two sleeps.
# shutdown: one worker and worker_shutdown_timeout 1s. The script starts a
#   request to /sleep and a stream session, whose handlers sleep for up to
#   10 seconds, sends SIGHUP, and waits until the old worker has ended.
# shared_dict: four workers. The script sends requests that add 1 to a key
#   of a shared dictionary 200 times each, from several connections at the
#   same time, writes a key and reads it in every worker, then reloads with
#   another size of one dictionary and with evict on another, and reads them
#   again.
# first_byte: one worker, in front of upstream servers that the script runs.
#   The requests and the keys that it prints are in _first_byte.rb.
# agent_reference: two workers, the reference agent proxy of
#   examples/agent-proxy in front of the mock providers. The requests and the
#   keys that it prints are in _agent_reference.rb.
# mcp_limit: four workers and a limit of Nginx::MCP::Limit. The requests and
#   the keys that it prints are in _mcp_limit.rb.
# mcp_pin: four workers that share the records of Nginx::MCP::Pin, in front of
#   servers that the script runs. The requests and the keys that it prints are
#   in _mcp_pin.rb.
# signature: two workers with the keys of Nginx::Signature that mruby_init
#   reads from a file, and a reload. The requests and the keys that it prints
#   are in _signature_workers.rb.
# remote_keys: two workers that share the keys of
#   Nginx::Signature::RemoteKeys, and two reloads. The requests and the keys
#   that it prints are in _remote_keys_workers.rb.
# content_length: one worker of a configuration without an mruby output
#   filter. The script sends each request and GET /next on one connection.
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
# The script prints one "key=value" line for each observation; the key
# response comes once for each request. The keys:
#   workers         the pids of the workers after the start, joined by ","
#   master          the pid of the master process that the script started
#   pid_file        the pid in the pid file of that nginx
#   response        isolation: "STATUS|BODY" of each request, in order
#   requests        isolation: the number of requests
#   before, script_before  reload: "STATUS|BODY" of /generation and /script
#                   before the reload
#   http_sleep_worker, stream_sleep_worker  reload: the pid of the worker
#                   that logged the start of each sleep
#   after           reload: "STATUS|BODY" of /generation once generation 2
#                   answers
#   script_after    reload: "STATUS|BODY" of /script once every old worker
#                   has logged "gracefully shutting down"
#   in_flight       reload: the sleeps that had not answered when every old
#                   worker had logged "gracefully shutting down", joined by ","
#   old_alive       reload: the old workers that still ran at that moment,
#                   joined by ","; an old worker without a sleep in flight
#                   may have ended already
#   http_in_flight  reload: "STATUS|BODY" of /sleep after "release"
#   stream_in_flight  reload: the bytes of the stream session after "release"
#   http_order, stream_order  reload: the order in the error log of the
#                   worker's "gracefully shutting down" and the "resumed" line
#                   of its sleep; "shutdown,resumed" when the worker began to
#                   shut down while the sleep was in flight
#   old_ended       reload: "N of M": how many old workers ended after
#                   "release"
#   new_workers     reload: the pids of the workers of generation 2
#   after_release   reload: "STATUS|BODY" of /generation after "release"
#   stream_after    reload: the bytes of a stream session to generation 2
#   exit            how the stop went: "master exited N; M of K workers
#                   ended", K counting the workers of every generation
#   error_lines     the number of lines of the error log at the level error
#                   or above (error, crit, alert, emerg)
#   error_line      the first such line, when there is one
#   sanitizer       the first sanitizer line of the error log or of the
#                   stderr log, when there is one
#   valgrind        under valgrind with "%p" in --log-file, once for the
#                   master and once for each worker: "PID:N", N the errors
#                   that its ERROR SUMMARY counts, or "PID:no summary"
#   shutdown_session  shutdown: the bytes of the stream session that slept
#                   across the reload
#   shutdown_seconds  shutdown: the seconds from the SIGHUP until the old
#                   worker ended
#   shutdown_started, shutdown_resumed  shutdown: how many times the stream
#                   code logged that it started and that it resumed
#   shutdown_request  shutdown: the bytes of the request to /sleep
#   shutdown_http_resumed  shutdown: how many times the handler of /sleep
#                   logged that it resumed
#   requests, sum   shared_dict: the number of requests to /incr, and the
#                   counter that each of them adds to 200 times
#   counts          shared_dict: how many different counts they answered
#   incr_workers    shared_dict: how many workers answered them
#   adds            shared_dict: "COUNT|SUM" of 32 requests to /add, sent
#                   eight at a time: how many answered, and how many entries
#                   they added together
#   lengths         shared_dict: the answers of 64 requests to /lengths, sent
#                   eight at a time, as "COUNT*STATUS|BODY" of each answer
#   writer          shared_dict: the answer of /set
#   reader          shared_dict: the answers of /get for that key, until
#                   every worker has answered
#   handshake       shared_dict: the body of a request over TLS
#   init_worker, exit_worker  shared_dict: the counters of the worker hooks,
#                   before the reload and once the old workers have ended
#   fill, fill_after  shared_dict: the answer of /fill before and after the
#                   reload
#   resized, resized_after  shared_dict: the answer of /get for the key of
#                   the dictionary whose size the reload changes
#   sum_after, requests_after  shared_dict: the counter after the reload, and
#                   the answer of one more /incr
#   exchange PATH   content_length: what nginx sent for the request to PATH
#                   and GET /next, encoded as hex
#   response STAGE NAME  failed_reload: what nginx sent for the request NAME,
#                   encoded as hex. STAGE is "start" or the name of the
#                   configuration that the last reload could not take
#   worker STAGE    failed_reload and stream_init: the pid of the worker that
#                   answered
#   readers STAGE   failed_reload: how many times the body reader has run
#   reload_error    failed_reload and stream_init: the first line that each
#                   failed reload wrote to the error log at the level error or
#                   above
#   connection      upstream_exiting: for each request before SIGQUIT, on
#                   which connection of nginx it came: "1" for the first one
#   response        upstream_exiting: what nginx sent for the third request,
#                   encoded as hex
#   alert           upstream_exiting: each line of the error log at the level
#                   alert
#   session STAGE   stream_init: the bytes of a stream session. STAGE is
#                   "start", the name of the configuration that the last
#                   reload could not take, or "taken"
#   session_init STAGE  stream_init: the generation that the code of the
#                   session read from the state that the init code left
#   init_runs       stream_init: the generations whose init code ran, in
#                   order, joined by ","
#   signal          stream_init: the exit status and the output of
#                   "nginx -s reload", joined by "|"
#   seconds         the time of the whole run
#   error           only when a step failed; the keys of the later steps are
#                   then missing

require 'socket'
require 'fileutils'
require_relative '_dynamic_modules'

# The upper bound, in seconds, of each wait. A wait ends as soon as its
# condition holds, so the bound counts only when nginx hangs. Under valgrind
# a start or a reload takes a few seconds ("Waiting for nginx to listen" in
# docs/test/README.md has the times of the test nginx).
LIMIT = Float(ENV['NGINX_HEATTIME'] || 60)

MODES = {
  'isolation' => { workers: 4, http: [18180], stream: [] },
  'reload' => { workers: 2, http: [18181], stream: [12379] },
  'shutdown' => { workers: 1, http: [18185], stream: [12393] },
  'shared_dict' => { workers: 4, http: [18180, 18181], stream: [] },
  'first_byte' => { workers: 1, http: [18180, 18181, 18185], stream: [], connections: 256 },
  'agent_reference' => { workers: 2, http: [18180, 18185], stream: [] },
  'mcp_limit' => { workers: 4, http: [18180], stream: [] },
  'mcp_pin' => { workers: 4, http: [18180], stream: [], connections: 256 },
  'signature' => { workers: 2, http: [18288], stream: [18289] },
  'remote_keys' => { workers: 2, http: [18180, 18181], stream: [], connections: 256 },
  'content_length' => { workers: 1, http: [18302], stream: [] },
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

# One HTTP/1.0 request on a connection of its own: "STATUS|BODY".
def get(port, path)
  raw = exchange(port, "GET #{path} HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
  head, body = raw.split("\r\n\r\n", 2)
  "#{head.to_s.split("\r\n")[0].to_s.split(' ')[1]}|#{body}"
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
  # what write_conf puts in the place of a text of the configuration, besides
  # __GENERATION__ and __PREFIX__
  attr_accessor :values

  def initialize(mode)
    @spec = MODES.fetch(mode)
    @values = {}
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
    @values.each { |text, value| body = body.gsub(text, value.to_s) }
    File.write(@conf, [
      dynamic_module_lines(@install),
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

  # The pid of the process that wrote a line of the error log.
  def self.line_pid(line)
    m = line.match(/\] (\d+)#\d+: /)
    m && m[1].to_i
  end

  # A worker counts as running while its pid runs a process whose command
  # line names nginx ("nginx: worker process", or the path of sbin/nginx
  # under valgrind) and that has not ended.
  def alive?(pid)
    p = processes[pid]
    !p.nil? && !p[:stat].start_with?('Z') && p[:args].include?('nginx')
  end

  # Sends SIGQUIT to the master that the pid file names, and waits until it
  # has ended. Returns how it ended and how many workers have.
  def quit
    workers
    kill(:QUIT, master)
    wait_until('the master to end after SIGQUIT') { Process.waitpid(@pid, Process::WNOHANG) }
    @status = $?
    "master #{describe(@status)}; #{workers_ended(now + LIMIT)} of #{@seen.size} workers ended"
  end

  # Sends SIGTERM to the workers and SIGQUIT to the master that the pid file
  # names, and waits until the master and every worker that it ran have ended.
  # A worker that gets SIGTERM ends at once, with its connections open, as it
  # does when the master gets SIGTERM. The master would then send SIGKILL to a
  # worker that has not ended about 1.6 seconds later, and the check for leaks
  # at the exit of a worker, of LeakSanitizer or of valgrind, can take longer.
  # After SIGQUIT it starts no other worker and waits for as long as they need.
  # Before it, the master can start one in the place of a worker that has
  # ended already; that one has no connection, and the command to shut down
  # ends it as well. A SIGTERM that a worker does not see at once, as "Stopping
  # nginx" in docs/test/README.md describes, takes effect when the command of
  # the master to shut down wakes the worker. After LIMIT seconds the master and
  # the workers that still run get SIGKILL, and so do the workers of a master
  # that ended without a signal of this script.
  def stop
    if @status
      workers_ended(now)
      return "nginx had ended: #{describe(@status)}"
    end

    workers.each { |pid| kill(:TERM, pid) }
    kill(:QUIT, master)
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
    errors = log.grep(ERROR_LEVEL)
    out 'error_lines', errors.size
    out 'error_line', errors.first unless errors.empty?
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

def run_isolation(nginx)
  port = MODES['isolation'][:http][0]
  out 'workers', nginx.start.join(',')
  out 'master', nginx.pid
  out 'pid_file', nginx.pid_file
  answers = Hash.new(0)
  requests = 0
  while (answers.size < MODES['isolation'][:workers] || answers.values.min < 2) && requests < 200
    response = get(port, '/worker')
    out 'response', response
    answers[response[/pid=(\d+)/, 1]] += 1
    requests += 1
  end
  out 'requests', requests
end

# The index of the first line of the error log that includes text and was
# written by pid; nil when there is none.
def log_index(lines, pid, text)
  lines.index { |l| l.include?(text) && WorkersNginx.line_pid(l) == pid }
end

def order(nginx, pid, resumed)
  lines = nginx.log
  shutdown = log_index(lines, pid, 'gracefully shutting down')
  back = log_index(lines, pid, resumed)
  return 'shutdown missing' unless shutdown
  return 'resumed missing' unless back

  shutdown < back ? 'shutdown,resumed' : 'resumed,shutdown'
end

def write_script(nginx, generation)
  File.write(nginx.prefix_path('script.rb'),
             "Nginx.rputs \"script generation #{generation} pid=\#{Nginx::Var.new.pid}\"\n")
end

def run_reload(nginx)
  http = MODES['reload'][:http][0]
  stream = MODES['reload'][:stream][0]
  old = nginx.start(1) { write_script(nginx, 1) }
  out 'workers', old.join(',')
  out 'master', nginx.pid
  out 'pid_file', nginx.pid_file
  out 'before', get(http, '/generation')
  out 'script_before', get(http, '/script')

  started = lambda do |what|
    wait_until("the #{what} sleep to start") do
      line = nginx.log.find { |l| l.include?("workers reload: #{what} sleep started") }
      line && WorkersNginx.line_pid(line)
    end
  end
  http_thread = Thread.new { get(http, '/sleep') }
  http_worker = started.call('http')
  stream_thread = Thread.new { exchange(stream) }
  stream_worker = started.call('stream')
  out 'http_sleep_worker', http_worker
  out 'stream_sleep_worker', stream_worker

  write_script(nginx, 2)
  nginx.reload(2)
  out 'after', wait_until('generation 2 to answer') {
    response = get(http, '/generation')
    response if response.include?('generation 2')
  }
  # An old worker serves the cached script of generation 1 until it shuts
  # down: the master signals the old workers only after it has started the
  # new ones (and waited 100 ms). /script is read after every old worker
  # has logged that it shuts down, when the old workers no longer accept.
  wait_until('every old worker to shut down') do
    lines = nginx.log
    old.all? { |p| log_index(lines, p, 'gracefully shutting down') }
  end
  out 'script_after', get(http, '/script')
  out 'in_flight', [http_thread.alive? ? 'http' : nil, stream_thread.alive? ? 'stream' : nil].compact.join(',')
  out 'old_alive', old.select { |p| nginx.alive?(p) }.join(',')

  FileUtils.touch(nginx.prefix_path('release'))
  [[http_thread, 'http_in_flight'], [stream_thread, 'stream_in_flight']].each do |thread, key|
    raise "#{key}: no answer within #{LIMIT} seconds" unless thread.join(LIMIT)

    out key, thread.value
  end
  out 'http_order', order(nginx, http_worker, 'workers reload: http sleep resumed')
  out 'stream_order', order(nginx, stream_worker, 'workers reload: stream sleep resumed')
  deadline = now + LIMIT
  sleep 0.05 while old.any? { |p| nginx.alive?(p) } && now < deadline
  out 'old_ended', "#{old.count { |p| !nginx.alive?(p) }} of #{old.size}"
  out 'new_workers', (nginx.workers - old).join(',')
  out 'after_release', get(http, '/generation')
  out 'stream_after', exchange(stream)
end

def run_shutdown(nginx)
  stream = MODES['shutdown'][:stream][0]
  old = nginx.start(1)
  out 'workers', old.join(',')
  out 'master', nginx.pid
  out 'pid_file', nginx.pid_file
  http = MODES['shutdown'][:http][0]
  request = Thread.new { exchange(http, "GET /sleep HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n") }
  session = Thread.new { exchange(stream) }
  wait_until('the http and stream sleeps to start') do
    lines = nginx.log
    %w[http stream].all? { |w| lines.any? { |l| l.include?("workers shutdown: #{w} sleep started") } }
  end
  reloaded_at = now
  nginx.reload(2)
  wait_until('the old worker to end') { old.none? { |p| nginx.alive?(p) } }
  out 'shutdown_seconds', format('%.2f', now - reloaded_at)
  raise "shutdown_session: no close within #{LIMIT} seconds" unless session.join(LIMIT)

  out 'shutdown_session', session.value
  raise "shutdown_request: no close within #{LIMIT} seconds" unless request.join(LIMIT)

  out 'shutdown_request', request.value
  lines = nginx.log
  out 'shutdown_http_resumed', lines.count { |l| l.include?('workers shutdown: http sleep resumed') }
  out 'shutdown_started', lines.count { |l| l.include?('workers shutdown: stream sleep started') }
  out 'shutdown_resumed', lines.count { |l| l.include?('workers shutdown: stream sleep resumed') }
end

def write_zones(nginx, resized, evicted)
  File.write(nginx.prefix_path('zones.conf'),
             "mruby_shared_dict resized #{resized};\nmruby_shared_dict evicted #{evicted};\n")
end

def run_shared_dict(nginx)
  port, tls = MODES['shared_dict'][:http]
  value = ->(key, dict = 'counters') { get(port, "/get?dict=#{dict}&key=#{key}")[/value=(.*)/, 1] }
  old = nginx.start(1) { write_zones(nginx, '1m', '1m') }
  out 'workers', old.join(',')
  out 'master', nginx.pid
  out 'pid_file', nginx.pid_file
  out 'init_worker', wait_until('the init_worker hooks') { n = value.call('init_worker'); n if n.to_i >= 4 }

  answers = Array.new(8) { Thread.new { Array.new(50) { get(port, '/incr') } } }.flat_map(&:value)
  out 'requests', answers.size
  out 'counts', answers.map { |a| a[/\A200\|pid=\d+ n=(\d+)\z/, 1] }.compact.uniq.size
  out 'incr_workers', answers.map { |a| a[/pid=(\d+)/, 1] }.uniq.size
  out 'sum', value.call('sum')

  adds = Array.new(8) { Thread.new { Array.new(4) { get(port, '/add') } } }.flat_map(&:value)
  out 'adds', "#{adds.grep(/\A200\|added=\d+\z/).size}|#{adds.sum { |a| a[/added=(\d+)/, 1].to_i }}"

  lengths = Array.new(8) { Thread.new { Array.new(8) { get(port, '/lengths') } } }.flat_map(&:value)
  out 'lengths', lengths.tally.map { |answer, n| "#{n}*#{answer}" }.sort.join(' ')

  out 'writer', get(port, '/set')
  readers = {}
  200.times do
    answer = get(port, '/get?dict=counters&key=writer')
    readers[answer[/pid=(\d+)/, 1]] = answer
    break if readers.size == old.size
  end
  readers.each_value { |answer| out 'reader', answer }
  out 'handshake', `curl -sk https://127.0.0.1:#{tls}/handshake`
  out 'fill', get(port, '/fill')
  out 'resized', value.call('key', 'resized')

  write_zones(nginx, '2m', '1m evict')
  nginx.reload(2)
  # every worker of generation 1 ends at once: no request is in flight
  wait_until('the old workers to end') { old.none? { |p| nginx.alive?(p) } }
  out 'new_workers', nginx.workers.join(',')
  out 'after', get(port, '/generation')
  out 'sum_after', value.call('sum')
  out 'requests_after', get(port, '/incr')[/n=.*/]
  out 'init_worker', value.call('init_worker')
  out 'exit_worker', value.call('exit_worker')
  out 'fill_after', get(port, '/fill')
  out 'resized_after', value.call('key', 'resized')
  out 'resized_after', get(port, '/size?dict=resized')
end

def run_content_length(nginx)
  port = MODES['content_length'][:http][0]
  nginx.start
  %w[/short /long /delete /proxied].each do |path|
    payload = "GET #{path} HTTP/1.1\r\nHost: localhost\r\n\r\n" \
              "GET /next HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    out "exchange #{path}", exchange(port, payload).unpack1('H*')
  end
end

# The configurations that a reload cannot take. None uses an mruby output body
# filter, event filter or body reader, which the configuration that the nginx
# started with does.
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
  # so does the check of mruby_variable, for a variable that map defines after it
  'variable_taken' => 'http { access_log off; mruby_variable $v; map $uri $v { default 1; } ' \
                      "server { listen 127.0.0.1:18369; } }\n",
}.freeze

FAILED_RELOAD_REQUESTS = {
  'masked' => "GET /masked.txt HTTP/1.1\r\n",
  'marked' => "GET /marked.txt HTTP/1.1\r\n",
  'event' => "GET /event.txt HTTP/1.1\r\n",
  'read' => "GET /read.txt HTTP/1.1\r\n",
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
    out "readers #{stage}", nginx.log.count { |l| l.include?('failed reload: read 8 bytes') }
  end

  workers = nginx.start do
    FileUtils.mkdir_p(nginx.prefix_path('html'))
    %w[masked marked read plain].each { |name| File.write(nginx.prefix_path("html/#{name}.txt"), "id=1234\n") }
    File.write(nginx.prefix_path('html/event.txt'), "data: id=1234\n\n")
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
  when 'isolation' then run_isolation(nginx)
  when 'reload' then run_reload(nginx)
  when 'shutdown' then run_shutdown(nginx)
  when 'shared_dict' then run_shared_dict(nginx)
  when 'content_length' then run_content_length(nginx)
  when 'failed_reload' then run_failed_reload(nginx)
  when 'upstream_exiting' then run_upstream_exiting(nginx)
  when 'stream_init' then run_stream_init(nginx)
  when 'agent_reference'
    require_relative '_agent_reference'
    run_agent_reference(nginx)
  when 'mcp_limit'
    require_relative '_mcp_limit'
    run_mcp_limit(nginx)
  when 'mcp_pin'
    require_relative '_mcp_pin'
    run_mcp_pin(nginx)
  when 'signature'
    require_relative '_signature_workers'
    run_signature(nginx)
  when 'remote_keys'
    require_relative '_remote_keys_workers'
    run_remote_keys(nginx)
  else
    require_relative '_first_byte'
    run_first_byte(nginx)
  end
rescue StandardError => e
  out 'error', "#{e.class}: #{e.message}"
ensure
  out 'exit', nginx.stop if nginx.pid
  nginx.collect
  out 'seconds', format('%.2f', now - started_at)
end

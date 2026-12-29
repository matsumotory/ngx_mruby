# An nginx of its own for the helpers of this directory that run with CRuby
# and need a configuration that the nginx of test.sh cannot have: a listen on
# a UNIX-domain socket, whose path must be short, or a directive that only
# some versions or builds of nginx know. A helper loads this file with
# require_relative; test.sh does not run it as a case.
#
# The nginx is a single process with the working directory
# NGINX_INSTALL_DIR/private_nginx/NAME/, so that a relative path in the
# configuration, such as "listen unix:s.sock", is a path in it. It writes its
# error log to NGINX_INSTALL_DIR/logs/private_nginx_NAME.error.log and its
# standard output and error to logs/private_nginx_NAME.stderr.log, where the
# sanitizer check of CI reads them.

require 'fileutils'
require 'socket'

class PrivateNginx
  LIMIT = 30 # seconds for the start, for each exchange and for the stop; ten times as many under a runner

  attr_reader :dir, :log

  # blocks is the configuration after the events block. runner is an argv
  # prefix, for example the suite's valgrind command, when the case needs it.
  def initialize(name, blocks, runner: [])
    install = ENV.fetch('NGINX_INSTALL_DIR')
    @nginx = File.join(install, 'sbin', 'nginx')
    @runner = runner
    @limit = runner.empty? ? LIMIT : 10 * LIMIT
    @dir = File.join(install, 'private_nginx', name)
    @log = File.join(install, 'logs', "private_nginx_#{name}.error.log")
    @stderr = File.join(install, 'logs', "private_nginx_#{name}.stderr.log")
    @conf = File.join(@dir, 'nginx.conf')
    FileUtils.rm_rf(@dir)
    FileUtils.mkdir_p(File.join(@dir, 'logs')) # for the default access_log
    FileUtils.rm_f([@log, @stderr])
    File.write(@conf, <<~CONF)
      #{load_module_lines(install)}
      daemon off;
      master_process off;
      pid #{@dir}/nginx.pid;
      error_log #{@log} notice;
      events { worker_connections 64; }
      #{blocks}
    CONF
  end

  # What nginx -t prints for the configuration. nginx -t frees nothing of the
  # configuration when it ends, so the leak check is off, as for nginx_t in
  # test/t/cases/_prelude.rb.
  def check
    asan = ENV['ASAN_OPTIONS'].to_s.split(':').reject { |o| o.start_with?('detect_leaks=') } + ['detect_leaks=0']
    IO.popen([{ 'ASAN_OPTIONS' => asan.join(':') }, *command, '-t', { chdir: @dir, err: %i[child out] }], &:read)
  end

  # nginx writes its pid file after it has opened every listening socket.
  def start
    @pid = Process.spawn(*command, chdir: @dir, out: @stderr, err: %i[child out])
    pidfile = File.join(@dir, 'nginx.pid')
    deadline = now + @limit
    until File.size?(pidfile)
      if Process.waitpid(@pid, Process::WNOHANG)
        @pid = nil
        raise "nginx ended during the start: #{describe($?)}"
      end
      raise "nginx did not start within #{@limit} seconds" if now > deadline

      sleep 0.05
    end
  end

  # SIGQUIT, and SIGKILL to a process that does not exit in time. Returns
  # "exited N" or "ended by signal N", or nil when nginx did not start. nginx
  # checks for the signal after it has handled its events: one that arrives
  # after the check and before nginx waits for events again stays unseen until
  # the next event, so it is sent again 1, 3, 7 and 15 seconds after the first,
  # as test.sh does for its nginx.
  def stop
    return nil unless @pid

    start = now
    deadline = start + @limit
    again = 1
    signal_quit
    until Process.waitpid(@pid, Process::WNOHANG)
      if now > start + again
        signal_quit
        again = again * 2 + 1
      end
      if now > deadline
        Process.kill(:KILL, @pid)
        Process.waitpid(@pid)
        return "killed after #{@limit} seconds"
      end
      sleep 0.05
    end
    describe($?)
  end

  # Sends the payload to a socket and returns what nginx sends until it
  # closes the connection.
  def exchange(sock, payload = '')
    sock.write(payload) unless payload.empty?
    deadline = now + @limit
    data = ''.b
    loop do
      remaining = deadline - now
      raise "no close from nginx within #{@limit} seconds" if remaining <= 0
      next unless IO.select([sock], nil, nil, remaining)

      chunk = sock.read_nonblock(4096, exception: false)
      return data if chunk.nil?

      data << chunk unless chunk == :wait_readable
    end
  rescue Errno::ECONNRESET
    data
  ensure
    sock.close
  end

  def unix(name)
    Dir.chdir(@dir) { UNIXSocket.new(name) }
  end

  def tcp(port, host = '127.0.0.1')
    Socket.tcp(host, port, connect_timeout: @limit)
  end

  # The matches of the pattern in the error log. The log also has the source
  # of the scripts, so a pattern accepts only what a script wrote.
  def logged(pattern)
    File.exist?(@log) ? File.read(@log).scrub.scan(pattern).flatten : []
  end

  # The first line of a sanitizer report, or nil.
  def sanitizer
    [@log, @stderr].select { |f| File.exist?(f) }.flat_map { |f| File.read(f).scrub.split("\n") }
                   .find { |l| l =~ /runtime error:|AddressSanitizer|LeakSanitizer/ }
  end

  private

  def now
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  def signal_quit
    Process.kill(:QUIT, @pid)
  rescue Errno::ESRCH
    nil
  end

  def command
    [*@runner, @nginx, '-p', "#{@dir}/", '-c', @conf, '-e', @log]
  end

  def describe(status)
    status.signaled? ? "ended by signal #{status.termsig}" : "exited #{status.exitstatus}"
  end

  # In a dynamic module build, ngx_mruby is a module, and NDK one that comes
  # first when test.sh built it so.
  def load_module_lines(install)
    mruby = File.join(install, 'modules', 'ngx_http_mruby_module.so')
    return '' unless File.exist?(mruby)

    ndk = File.join(install, 'modules', 'ndk_http_module.so')
    with_ndk = File.exist?(ndk) && ENV['NDK_LINKED'].to_s.empty?
    "#{"load_module #{ndk};" if with_ndk} load_module #{mruby};"
  end
end

# Runs the block with a PrivateNginx that has started, stops it, and prints
# one "key=value" line for each entry that the block put into its Hash, then
# "exit" (what stop returned), "sanitizer" when there is a report, and
# "error" when a step raised.
def private_nginx(name, blocks)
  nginx = PrivateNginx.new(name, blocks)
  result = {}
  begin
    nginx.start
    yield nginx, result
  rescue StandardError => e
    result['error'] = "#{e.class}: #{e.message}".gsub("\n", ' ')
  ensure
    result['exit'] = nginx.stop
    result['sanitizer'] = nginx.sanitizer
  end
  result.each { |key, value| puts "#{key}=#{value}" unless value.nil? }
end

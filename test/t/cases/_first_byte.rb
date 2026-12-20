# The mode "first_byte" of test/t/cases/_workers.rb, which loads this file:
# the upstream servers, the requests to the nginx of
# test/conf/workers/first_byte.conf, and the keys that the mode prints.
# Case: test/t/cases/upstream_first_byte_timeout.rb.
#
# A request prints two lines: its key with "STATUS UPSTREAM_STATUS
# UPSTREAM_ADDR|BODY", and "KEY_seconds" with the seconds that it took. The
# ports of the upstream servers are replaced by their names (A, B, V, MUTE,
# FULL). The other keys are printed where they are observed, below.

# The waits that end without a deadline, in seconds. The deadlines of the
# configuration that end are 1 and 3 seconds.
LONG = 3.5

# An HTTP server on a free port, one thread for each connection. The last part
# of the path of a request, or its header X-Do, names what it does.
class FirstByteServer
  attr_reader :port

  def initialize(name)
    @name = name
    @server = TCPServer.new('127.0.0.1', 0)
    @port = @server.addr[1]
    @lock = Mutex.new
    @seen = []
    @connections = 0
    @release = Queue.new
    Thread.new { loop { accept(@server.accept) } }
  end

  # The requests, in the order in which they came: what and the query, the
  # number of the connection, the bytes of the body, and the state, "held"
  # until the answer is written ("answered") or nginx has closed the
  # connection ("closed").
  def seen
    @lock.synchronize { @seen.map(&:dup) }
  end

  # Lets an answer "session" or "released" go on.
  def release
    @release << true
  end

  # The request with a query, once it has come.
  def request(query)
    wait_until("#{@name} to get the request with #{query}") { seen.find { |s| s[:query] == query } }
  end

  private

  def accept(sock)
    number = @lock.synchronize { @connections += 1 }
    Thread.new do
      serve(sock, number)
    rescue IOError, SystemCallError
      nil # nginx closed the connection
    ensure
      sock.close unless sock.closed?
    end
  end

  def serve(sock, number)
    while (line = sock.gets)
      path, query = line.split(' ')[1].to_s.split('?', 2)
      headers = {}
      while (header = sock.gets) && header != "\r\n"
        name, value = header.chomp.split(': ', 2)
        headers[name.downcase] = value
      end
      body = read_body(sock, headers)
      what = headers['x-do'].to_s.empty? ? path.split('/').last : headers['x-do']
      entry = { what: what, query: query, connection: number, bytes: body.bytesize, state: 'held' }
      @lock.synchronize { @seen << entry }
      return unless answer(sock, what, body, entry)

      @lock.synchronize { entry[:state] = 'answered' }
    end
  end

  def read_body(sock, headers)
    return sock.read(headers['content-length'].to_i).to_s unless headers['transfer-encoding'] == 'chunked'

    body = ''.b
    while (size = sock.gets.to_i(16)).positive?
      body << sock.read(size)
      sock.gets
    end
    sock.gets
    body
  end

  def respond(sock, entry, body, header = '')
    sock.write("HTTP/1.1 200 OK\r\nX-Connection: #{entry[:connection]}\r\n#{header}" \
               "Content-Length: #{body.bytesize}\r\n\r\n#{body}")
    true
  end

  # Writes the answer. Returns false when the connection has no next request.
  def answer(sock, what, body, entry)
    case what
    when 'fast' then respond(sock, entry, "fast #{@name}")
    when 'cached' # without an ETag, nginx copies a null pointer into the header of the cache file
      respond(sock, entry, "cached #{@name}", %(ETag: "cached"\r\n))
    when 'echo' then respond(sock, entry, "#{@name} #{body}")
    when 'failover' # A never answers
      @name == 'A' ? hold(sock, entry) : respond(sock, entry, "#{@name} #{body}")
    when 'late' # a tenth of the deadline
      sleep 0.3
      respond(sock, entry, "late #{@name}")
    when 'delay'
      sleep LONG
      respond(sock, entry, "delay #{@name}")
    when 'silent' then hold(sock, entry)
    when 'status_line'
      sock.write("HTTP/1.1 200 OK\r\n")
      hold(sock, entry)
    when 'part'
      sock.write("HTTP/1.1 200 OK\r\nX-Part: 1\r\nContent-Len")
      hold(sock, entry)
    when 'early', 'early_silent' # a 103 before the final header
      sock.write("HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n")
      return hold(sock, entry) if what == 'early_silent'

      sleep 0.3
      respond(sock, entry, "early #{@name}")
    when 'stream' # a chunk every 0.1 s
      n = (LONG / 0.1).round
      sock.write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
      n.times do |i|
        sock.write("3\r\n%03d\r\n" % i)
        sleep 0.1
      end
      sock.write("0\r\n\r\n")
      true
    when 'pause' # one pause in the middle of the body
      sock.write("HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nbefore")
      sleep LONG
      sock.write('after')
      true
    when 'released' # nothing until release
      @release.pop
      respond(sock, entry, "released #{@name}")
    when 'session' # a session of sticky learn, and a body that goes on until release
      sock.write("HTTP/1.1 200 OK\r\nX-Session: s\r\nContent-Length: 11\r\n\r\nbefore")
      sleep LONG
      @release.pop
      sock.write('after')
      true
    else respond(sock, entry, "unknown #{what}")
    end
  end

  # Waits until nginx closes the connection.
  def hold(sock, entry)
    begin
      loop { sock.readpartial(4096) }
    rescue EOFError, SystemCallError
      nil
    end
    @lock.synchronize { entry[:state] = 'closed' }
    false
  end
end

# A TCP server that reads and never writes.
def mute_server
  server = TCPServer.new('127.0.0.1', 0)
  Thread.new do
    loop do
      sock = server.accept
      Thread.new do
        loop { sock.readpartial(4096) }
      rescue EOFError, SystemCallError
        sock.close
      end
    end
  end
  server.addr[1]
end

# A listening socket whose queue of connections is full, so that a new one is
# neither accepted nor refused. Returns its port and the sockets, which have to
# stay open; nil in the place of the sockets when the system answers a new
# connection all the same.
def full_server
  server = Socket.new(:INET, :STREAM)
  server.bind(Addrinfo.tcp('127.0.0.1', 0))
  server.listen(1)
  address = server.local_address
  sockets = [server]
  64.times do
    sock = Socket.new(:INET, :STREAM)
    sockets << sock
    sock.connect_nonblock(address, exception: false)
    _, writable = IO.select(nil, [sock], nil, 0.5)
    # no answer to the SYN
    return [address.ip_port, sockets] if writable.nil?
  end
  [address.ip_port, nil]
end

# One HTTP/1.1 request on a connection of its own: [status, headers, body],
# with the last headers of a name. The block gets the socket after the header
# of the request.
def first_byte_request(port, path, method: 'GET', host: '127.0.0.1', body: nil, length: nil)
  Socket.tcp('127.0.0.1', port, connect_timeout: LIMIT) do |sock|
    head = "#{method} #{path} HTTP/1.1\r\nHost: #{host}\r\nConnection: close\r\n"
    length ||= body && body.bytesize
    head << "Content-Length: #{length}\r\n" if length
    sock.write("#{head}\r\n#{body}")
    yield sock if block_given?
    raw = read_until_close(sock)
    head, body = raw.split("\r\n\r\n", 2)
    lines = head.to_s.split("\r\n")
    headers = lines.drop(1).to_h { |l| l.split(': ', 2) }
    body = unchunk(body.to_s) if headers['Transfer-Encoding'] == 'chunked'
    [lines[0].to_s.split(' ')[1], headers, body]
  end
end

def unchunk(data)
  body = ''.b
  until data.empty?
    size, data = data.split("\r\n", 2)
    n = size.to_i(16)
    return body if n.zero?

    body << data[0, n]
    data = data[(n + 2)..].to_s
  end
  "#{body}[the last chunk is missing]"
end

# Sends n bytes of a body, one each 0.1 s.
def drip(sock, n)
  n.times do
    sleep 0.1
    sock.write('x')
  end
end

# Runs the steps, each a lambda that prints nothing and returns a Hash of keys
# and values, at the same time, and prints what they return.
def first_byte_steps(steps)
  threads = steps.map do |step|
    Thread.new do
      step.call
    rescue StandardError => e
      { 'error' => "#{e.class}: #{e.message} #{e.backtrace.first}" }
    end
  end
  threads.each { |t| t.value.each { |key, value| out key, value } }
end

# The addresses of a text with the names of the servers in names. A method,
# not a lambda of run_first_byte: the steps call it from threads of their own,
# and the threads would share the $~ of one lambda, so that a thread could read
# the match of another. The block reads only its argument, and split, unlike a
# regular expression, does not set $~.
def first_byte_named(text, names)
  text.to_s.gsub(/127\.0\.0\.1:\d+/) { |m| names[m.split(':').last.to_i] || m }
end

def run_first_byte(nginx)
  a, b, v = %w[A B V].map { |name| FirstByteServer.new(name) }
  mute = mute_server
  full, full_sockets = full_server
  names = { a.port => 'A', b.port => 'B', v.port => 'V', mute => 'MUTE', full => 'FULL' }
  port, level, = MODES['first_byte'][:http]
  nginx.values = { '__A__' => a.port, '__B__' => b.port, '__V__' => v.port, '__MUTE__' => mute, '__FULL__' => full }
  workers = nginx.start(1)
  out 'workers', workers.join(',')
  out 'master', nginx.pid
  out 'pid_file', nginx.pid_file
  before = get(port, '/generation')
  out 'before', before

  named = ->(text) { first_byte_named(text, names) }
  # the two lines of a request
  send = lambda do |key, path, at: port, **options, &block|
    started = now
    status, headers, body = first_byte_request(at, path, **options, &block)
    { key => "#{status} #{headers['X-Upstream-Status']} #{named.call(headers['X-Upstream-Addr'])}|#{body.to_s[0, 400]}",
      "#{key}_seconds" => format('%.2f', now - started) }
  end
  step = ->(*args, **options, &block) { -> { send.call(*args, **options, &block) } }

  first_byte_steps([
    # a header, none, and a part of one
    step.call('silent', '/on/silent?log=silent'),
    step.call('status_line', '/on/status_line'),
    step.call('part', '/on/part'),
    step.call('fast', '/server/fast', at: level, host: 'server.test'),
    step.call('late', '/server/late', at: level, host: 'server.test'),
    step.call('early', '/server/early', at: level, host: 'server.test'),
    step.call('early_off', '/off/early'),
    step.call('early_silent', '/on/early_silent'),
    # a body that takes longer than the deadline
    step.call('stream', '/server/stream', at: level, host: 'server.test'),
    step.call('stream_unbuffered', '/on_unbuffered_response/stream'),
    step.call('pause', '/on_unbuffered_response/pause'),
    # no directive, 0, and the levels
    step.call('off', '/off/delay'),
    step.call('http', '/http/silent?log=http', at: level),
    step.call('zero', '/zero/delay', at: level),
    step.call('server', '/server/silent?log=server', at: level, host: 'server.test'),
    step.call('nested', '/nested/inner/silent?log=nested', at: level, host: 'server.test'),
    step.call('if', '/if/silent?log=if&if=1', at: level, host: 'server.test'),
    # addresses from variables
    step.call('variable', '/variable/delay?log=variable'),
    step.call('variable_off', '/variable_off/fast?log=variable_off'),
    step.call('variable_block', '/variable_block/silent?log=variable_block'),
    # the first answer is put in the cache, the second comes from it
    lambda {
      %w[miss hit].map { |n| send.call("variable_#{n}", "/variable_cache/cached?log=variable_#{n}") }.reduce(:merge)
    },
    # connections that do not come about
    step.call('tls', '/tls/?log=tls'),
    (step.call('full', '/full/?log=full') if full_sockets),
    (step.call('full_unbuffered', '/full_unbuffered/', method: 'POST', body: 'a part', length: 100) if full_sockets),
    # the other modules
    *%w[fastcgi uwsgi scgi memcached grpc http2].map { |m| step.call(m, "/modules/#{m}/") },
    # a TLS session that the first request leaves for the second
    lambda {
      Array.new(2) { |i| send.call("tls_session#{i}", '/tls_session/') }.reduce(:merge)
    },
    # the algorithms of the upstream block
    *%w[least_conn hash chash ip_hash random sticky_cookie].map { |n| step.call(n, "/block/#{n}/silent") },
    # the next server of the block: A fails and is not asked again
    lambda {
      Array.new(2) { |i| send.call("backup#{i}", '/backup/failover') }.reduce(:merge)
    },
    # neither server of the block answers
    step.call('two_silent', '/two/silent?log=two'),
    # a POST: not sent again, and sent again with non_idempotent
    step.call('post', '/again/failover', method: 'POST', body: 'a body'),
    step.call('post_non_idempotent', '/again_non_idempotent/failover', method: 'POST', body: 'a body'),
    # a body that nginx passes on as the client sends it: a byte each 0.1 s
    step.call('unbuffered', '/unbuffered/echo', method: 'POST', length: 35) { |sock| drip(sock, 35) },
    # the same, and then no answer: the seconds after the body
    lambda {
      sent = nil
      result = send.call('unbuffered_silent', '/unbuffered/silent', method: 'POST', length: 15) do |sock|
        drip(sock, 15)
        sent = now
      end
      result.merge('unbuffered_silent_after_body' => format('%.2f', now - sent))
    },
    # each keepalive: the second request, which A does not answer, goes over
    # the connection of the first, and the third over a new one
    *%w[default explicit local mruby].map do |name|
      lambda {
        path = "/block/keepalive_#{name}"
        first = first_byte_request(port, "#{path}/fast?id=#{name}1")[1]['X-Connection']
        started = now
        status, = first_byte_request(port, "#{path}/silent?log=keepalive_#{name}")
        seconds = now - started
        third = first_byte_request(port, "#{path}/fast?id=#{name}3")[1]['X-Connection']
        fourth = first_byte_request(port, "#{path}/fast?id=#{name}4")[1]['X-Connection']
        given_up = a.request("log=keepalive_#{name}")
        { "keepalive_#{name}" => "status=#{status} reused=#{given_up[:connection].to_s == first} " \
                                 "new=#{third != first} reused_again=#{third == fourth}",
          "keepalive_#{name}_seconds" => format('%.2f', seconds) }
      }
    end,
    # sticky learn takes the session from the header of the response, so a
    # second request goes to the same server while the first body goes on
    lambda {
      first = Thread.new { send.call('sticky_learn0', '/block/sticky_learn/session') }
      server = wait_until('the first request of sticky learn') {
        [a, b].find { |x| x.seen.any? { |s| s[:what] == 'session' } }
      }
      sleep 0.3
      rest = Array.new(3) { |i| send.call("sticky_learn#{i + 1}", '/block/sticky_learn/fast?session=s') }
      state = server.seen.find { |s| s[:what] == 'session' }[:state]
      server.release
      first.value.merge(*rest).merge('sticky_learn_server' => server == a ? 'A' : 'B', 'sticky_learn_state' => state)
    },
    # error_page: each of the two upstreams has a time of its own, 1 and 3 seconds
    step.call('error_page', '/error_page/silent?second=late'),
    step.call('error_page_silent', '/error_page/silent?second=silent'),
    step.call('sub_request', '/sub_request')
  ].compact)
  out 'full_skipped', 'the system answers a connection to a full queue' unless full_sockets
  # the lines of the directive and of the timeouts of nginx
  log = lambda do |key|
    lines = File.read(nginx.prefix_path('http.log')).split("\n").grep(/\?log=#{key}[ "&]/)
    lines = lines.grep(/mruby_upstream_first_byte_timeout|upstream timed out/)
    out "log_#{key}", lines.map { |l| l[/\[(\w+)\]/, 1] + l[/\*\d+( .*?), client: /, 1].to_s }.join('; ')
  end
  %w[silent http server nested if variable variable_off variable_block variable_miss variable_hit tls full two
     keepalive_default keepalive_explicit keepalive_local keepalive_mruby].each(&log)

  # a client that goes away while nginx waits: nginx gives the attempt up at
  # once, and nothing is left when the time of the deadline has passed
  sock = TCPSocket.new('127.0.0.1', port)
  sock.write("GET /on/silent?log=abort HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
  a.request('log=abort')
  sock.close
  wait_until('nginx to close the upstream connection') { a.request('log=abort')[:state] == 'closed' }
  sleep 1.2
  log.call('abort')
  out 'after_abort', get(port, '/generation') == before

  # a reload while a request waits, whose deadline ends long after it: under
  # valgrind, the new worker can take longer to answer than the other deadlines
  waiting = Thread.new { send.call('reload', '/long/released?id=reload') }
  a.request('id=reload')
  nginx.reload(2)
  wait_until('generation 2 to answer') { get(port, '/generation').include?('generation 2') }
  nginx.workers # so that its processes are known, should the master be killed
  out 'reload_in_flight', waiting.alive?
  started = now
  a.release
  waiting.value.each { |key, value| out key, value }
  wait_until('the old worker to end') { workers.none? { |p| nginx.alive?(p) } }
  out 'reload_old_worker', 'ended'
  out 'reload_old_worker_seconds', format('%.2f', now - started)
  send.call('reload_after', '/on/silent').each { |key, value| out key, value }

  # nginx -s quit while a request waits: the worker ends after the request
  waiting = Thread.new { send.call('quit', '/on/silent?id=quit') }
  a.request('id=quit')
  out 'quit_exit', nginx.quit
  waiting.value.each { |key, value| out key, value }
end


#!/usr/bin/env ruby
# frozen_string_literal: true

# Client and raw SSE upstream for test/t/cases/event_change.rb (CRuby). It
# starts an upstream on 127.0.0.1:18296 (the upstream event_change_sse of
# test/conf/conf.d/114-event-change.conf) in this process, sends the requests
# of one mode to nginx on 18285 and 18286, stops the upstream, and prints one
# "key=value" line per test: "ok" when the response, its end, the access log
# and what the upstream saw are all as expected, or what differed.
#
# Usage: ruby test/t/cases/_event_change_client.rb MODE
#
#   splits  streams with every kind of line end, a byte order mark, comments
#           and other fields, split into two pieces at every byte and into
#           pieces of one byte, unchanged and with each method and with
#           combinations of them
#   fuzz    random streams with random changes, split at random places
#           (EVENT_CHANGE_FUZZ streams, 300 by default, from the seed
#           EVENT_CHANGE_SEED)
#   methods what the methods write and what they refuse
#   finish  Nginx::Filter::Event#finish: the end that the client gets, the
#           connection to the upstream, what comes after the event
#   errors  each case in which the filter cannot check an event or a
#           response, with on_error=stop and with on_error=pass: of an
#           upstream, of a handler and of a subrequest, and the 502
#   slow    a client that reads late
#   memory  the request pool of a long stream
#   cache   proxy_cache and proxy_store
#   others  responses without events, headers, gzip, a file, SSI, a
#           subrequest, inheritance
#   cut     an upstream that ends or stops in the middle of a stream, over TLS
#   http23  HTTP/2 and HTTP/3
#
# The upstream runs in this process: a test gives a block that writes the
# response of its request with an Exchange below, byte for byte and when the
# test says so, and that sees when nginx closes the connection. Each request
# has the request header X-Case, which names the block and which the access
# log logs/event_change.log of nginx gives first on its line. In every mode,
# the whole body of the response is compared.
#
# Every wait has a limit of LIMIT seconds, long enough for nginx under
# valgrind on a loaded machine, where the response of the tests late_* can
# stop for more than 60 seconds while nginx changes events one after another
# in one iteration of its event loop. A longer limit changes no expected
# value: only a response that does stop is reported later. An exception in a test is the value of its line. When something
# else fails, the script prints error=<message> and exits with 1; the lines
# printed before stay.

require 'json'
require 'open3'
require 'socket'
require 'timeout'
require 'zlib'
require_relative '../client'
require_relative '../../soak/http_client'

# Under valgrind, a full GC at every allocation (MRB_GC_STRESS) makes a request
# of these tests take 0.2 to 0.3 seconds, and the modes splits, slow and memory
# took more than nine tenths of the case. Three things are fewer there, and
# nothing is in the other builds, the sanitizer build included:
#
# - splits: a split beside a line end, where a line or an event ends, and the
#   pieces of one byte still go through every way to change the stream. Each
#   split inside a line goes through one of the ways in turn, not through all
#   of them: what is kept of a line that is not complete does not depend on
#   what the code does with the event later.
# - slow: 12 MB of events instead of 32 MB in the streams that end with their
#   upstream. They still are more than the sockets and nginx hold, so the
#   upstream waits for the client.
# - memory: 1000 events, not 3000. The other builds measure the request pool
#   over the long stream.
#
# The functions and branches of the event filter that the case runs are the
# same with both amounts (gcov). TEST_SH_VALGRIND_FULL=1 runs everything under
# valgrind too.
FEWER = ENV['NGINX_RUNNER'].to_s.include?('valgrind') && ENV['TEST_SH_VALGRIND_FULL'].to_s.empty?

LIMIT = 180
PORT = 18285
TLS_PORT = 18286
UPSTREAM_PORT = 18296
PREFIX = ENV.fetch('NGINX_INSTALL_DIR', File.expand_path('../../../build/nginx', __dir__))
LOG = File.join(PREFIX, 'logs/event_change.log')
ERROR_LOG = File.join(PREFIX, 'logs/error.log')
BOM = "\xEF\xBB\xBF".b

def now
  Process.clock_gettime(Process::CLOCK_MONOTONIC)
end

def out(key, value)
  puts "#{key}=#{value.to_s.gsub("\n", '\\n')}"
  $stdout.flush
end

def hex(str)
  str.b.unpack1('H*')
end

# Waits until the block gives a value; raises after LIMIT seconds.
def wait_for(what)
  deadline = now + LIMIT
  loop do
    value = yield
    return value if value
    raise "#{what}: not within #{LIMIT} s" if now > deadline

    sleep 0.01
  end
end

# One request on a connection of the upstream, for the block of a test.
class Exchange
  attr_reader :sock, :head, :connection, :closed

  def initialize(sock, head, connection)
    @sock = sock
    @head = head
    @connection = connection
    @chunked = true
    @closed = false
  end

  # The header of a response: chunked, or with the length, or (:close)
  # until the connection closes.
  def start(status = '200 OK', type: 'text/event-stream', length: :chunked, headers: {})
    @chunked = length == :chunked
    lines = ["HTTP/1.1 #{status}"]
    lines << "Content-Type: #{type}" if type
    headers.each { |k, v| lines << "#{k}: #{v}" }
    case length
    when :chunked then lines << 'Transfer-Encoding: chunked'
    when :close then lines << 'Connection: close'
    else lines << "Content-Length: #{length}"
    end
    @sock.write("#{lines.join("\r\n")}\r\n\r\n")
  end

  # Writes one piece of the body with one write.
  def write(piece)
    return if piece.empty?

    @sock.write(frame(piece))
  end

  def frame(piece)
    @chunked ? "#{piece.bytesize.to_s(16)}\r\n#{piece}\r\n".b : piece.b
  end

  # The end of a chunked body.
  def finish
    @sock.write("0\r\n\r\n") if @chunked
  end

  # Holds back what is written after it until the connection closes. The end
  # of the connection is then in the same segment as the last bytes, and nginx
  # reads both at once.
  def cork
    option = %i[TCP_CORK TCP_NOPUSH].find { |name| Socket.const_defined?(name) }
    @sock.setsockopt(Socket::IPPROTO_TCP, Socket.const_get(option), 1) if option
  end

  # Closes the connection, with a reset instead of an end when reset is true.
  def close(reset: false)
    @sock.setsockopt(Socket::SOL_SOCKET, Socket::SO_LINGER, [1, 0].pack('ii')) if reset
    @sock.close
  end

  # Waits until nginx closes the connection: true, or false when it is still
  # open after the seconds.
  def closed_by_nginx?(seconds = LIMIT)
    return @closed if @closed
    return false unless @sock.wait_readable(seconds)

    @closed = @sock.read_nonblock(1, exception: false).nil?
  rescue SystemCallError
    @closed = true
  end
end

# The raw SSE upstream: one thread per connection, which serves requests
# until nginx or the block of a test closes it.
class Upstream
  def initialize(port)
    @server = TCPServer.new('127.0.0.1', port)
    @plans = {}
    @count = 0
    @lock = Mutex.new
    @thread = Thread.new { accept_loop }
  end

  # The block writes the response of the request with this X-Case. Its value
  # goes to the queue that this returns, or its exception.
  def plan(id, &block)
    done = Queue.new
    @lock.synchronize { @plans[id] = [block, done] }
    done
  end

  # The number of connections that nginx opened.
  def connections
    @lock.synchronize { @count }
  end

  def stop
    @server.close
    @thread.join(5)
  end

  private

  def accept_loop
    loop do
      sock = @server.accept
      sock.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
      number = @lock.synchronize { @count += 1 }
      Thread.new(sock, number) { |s, n| serve(s, n) }
    end
  rescue IOError, SystemCallError
    nil
  end

  def serve(sock, number)
    rest = +''.b
    loop do
      rest << sock.readpartial(65_536) until rest.include?("\r\n\r\n")
      head, rest = rest.split("\r\n\r\n", 2)
      id = head[/^x-case: (.*?)\r?$/i, 1]
      block, done = @lock.synchronize { @plans[id] }
      raise "no plan for #{id.inspect}" unless block

      begin
        exchange = Exchange.new(sock, head, number)
        done << block.call(exchange)
      rescue StandardError => e
        done << e
        return
      end
      return if exchange.closed || sock.closed?
    end
  rescue IOError, SystemCallError
    nil
  ensure
    sock.close unless sock.closed?
  end
end

UPSTREAM = Upstream.new(UPSTREAM_PORT)

# What nginx should make of a stream, by the rules of
# docs/proposals/archive/sse-event-edit.md (3.4, 4.1 and 4.3), written
# without a look at how the stream was split. ops has the operations of X-Ops
# with their arguments as bytes. body is what the client gets, ending
# :complete or :cut, seen the events that the code ran for, count and last
# the values of the variables.
class Model
  attr_reader :body, :ending, :seen, :count, :last, :finished

  def initialize(stream, ops: {}, listed: %w[message update], max_size: 1024 * 1024, pass: false)
    @ops = ops
    @listed = listed
    @max_size = max_size
    @pass = pass
    @body = +''.b
    @ending = :complete
    @finished = false
    @seen = []
    @count = 0
    @last = +''.b
    s = stream.b
    if s.start_with?(BOM)
      @body << BOM
      s = s.byteslice(3..)
    elsif s.bytesize < 3 && BOM.start_with?(s)
      # bytes that may still become a byte order mark
      return
    end
    read(s)
  end

  private

  def listed?(name)
    @listed.include?(name.to_s.empty? ? 'message' : name)
  end

  def read(stream)
    reset
    stream.scan(/([^\r\n]*)(\r\n|\r|\n|\z)/n) do |line, eol|
      break if line.empty? && eol.empty?

      if line.empty?
        ended(eol)
      else
        take(line, eol)
      end
      return if @finished || @ending == :cut
    end
    # an event without its empty line is not sent
  end

  def reset
    @open = @released = @unchecked = false
    @raw = +''.b
    @name = nil
    @data = nil
  end

  def take(line, eol)
    if !@open && line.start_with?(':')
      @body << line << eol
      return
    end
    @open = true
    @released ? @body << line << eol : @raw << line << eol
    field, value = line.include?(':') ? line.split(':', 2) : [line, +''.b]
    value = value.byteslice(1..) if value.start_with?(' ')
    whole = !eol.empty?
    case field
    when 'event'
      # a line without its end does not name the event yet
      @name = value if whole || value.bytesize > 256
    when 'data'
      @data = (@data || +''.b) << value << "\n"
    end
    return if @released

    return release if @name && (@name.bytesize > 256 || !listed?(@name))
    return if @raw.bytesize <= @max_size
    # a field name of up to 5 bytes, and the value of an event field, are
    # read to their end first
    return if !whole && (line.start_with?('event:') || (line.bytesize < 6 && !line.include?(':')))

    if @name || @listed.include?('message')
      failed
    else
      release
    end
  end

  def release
    @released = true
    @body << @raw
    @raw = +''.b
  end

  def failed
    if @pass
      @unchecked = true
      release unless @released
    else
      @ending = :cut
    end
  end

  def ended(eol)
    unless @data
      @released || !@open ? @body << eol : @body << @raw << eol
      return reset
    end
    name = @name.to_s.empty? ? 'message' : @name
    @count += 1
    @last = name.byteslice(0, 256)
    if name.bytesize <= 256 && listed?(name)
      if !@released
        run(name, @data.byteslice(0...-1), eol)
      else
        failed unless @unchecked
        @body << eol unless @ending == :cut
      end
    else
      @released ? @body << eol : @body << @raw << eol
    end
    reset unless @ending == :cut
  end

  def run(name, data, eol)
    @seen << [name, data]
    first = @raw[/\r\n|\r|\n/n]
    before = +''.b
    instead = nil
    (@ops[@seen.size] || @ops['*'] || []).each do |op, *args|
      case op
      when 'data'
        kept = @raw.scan(/([^\r\n]*)(?:\r\n|\r|\n)/n).map(&:first).grep(/\A(?:id|retry)(?::|\z)/n)
        instead = written([@name.to_s.empty? ? nil : @name, args[0]], first, kept)
      when 'delete' then instead = +''.b
      when 'insert' then args.each { |e| before << written(e, first) }
      when 'finish'
        instead = args.map { |e| written(e, first) }.join
      when 'raise', 'yield'
        # nothing of what the code decided before counts
        @finished = false
        failed
        @body << eol unless @ending == :cut
        return nil
      end
      @finished = op == 'finish' if %w[data delete finish].include?(op)
    end
    @body << before
    instead ? @body << instead : @body << @raw << eol
  end

  def written(event, eol, kept = [])
    name, data = event.is_a?(Array) ? event : [nil, event]
    lines = name.to_s.empty? ? [] : ["event: #{name}".b]
    lines.concat(kept)
    lines.concat(data.b.split(/\r\n|\r|\n/n, -1).map { |l| 'data: '.b + l })
    lines << 'data: ' if data.empty?
    lines.map { |l| l + eol }.join + eol
  end
end

# X-Ops for the operations of a test.
def ops_header(ops)
  arg = lambda do |a|
    next a if a.is_a?(Integer)

    a.is_a?(Array) ? [a[0] && hex(a[0]), hex(a[1])] : hex(a)
  end
  JSON.generate(ops.to_h { |n, list| [n.to_s, list.map { |op, *args| [op, *args.map(&arg)] }] })
end

# A value that escape=json of nginx wrote.
def unescape_json(field)
  field.b.gsub(/\\(u[0-9a-fA-F]{4}|.)/n) do
    esc = Regexp.last_match(1)
    case esc
    when 'n' then "\n"
    when 'r' then "\r"
    when 't' then "\t"
    when 'b' then "\b"
    when 'f' then "\f"
    else esc.start_with?('u') ? [esc[1..].to_i(16)].pack('C') : esc
    end
  end
end

LogLine = Struct.new(:status, :end, :count, :last, :oversize, :seen)

# The size of a log, and its text after a size.
def log_size(log)
  File.exist?(log) ? File.size(log) : 0
end

def log_after(log, size)
  File.open(log, 'rb') { |f| f.seek(size) && f.read }
end

LOG_START = log_size(LOG)

# The line of the access log for the case id, after the size from.
def log_line(id, from = LOG_START)
  wait_for("the access log line of #{id}") do
    # nginx writes a line with one write(), which a read at the same time can
    # see in part: only a line with its newline is complete
    line = log_after(LOG, from).lines.find { |l| l.start_with?("#{id}\t") && l.end_with?("\n") }
    line && LogLine.new(*line.chomp.split("\t", -1).drop(1).map { |f| unescape_json(f) })
  end
end

$case = 0
CASE_LOCK = Mutex.new

def next_id
  number = CASE_LOCK.synchronize { $case += 1 }
  "#{ARGV[0]}-#{Process.pid}-#{number}"
end

Result = Struct.new(:status, :headers, :body, :ending, :log, :upstream, :error_log_from) do
  # what error.log got since the request was sent
  def errors
    log_after(ERROR_LOG, error_log_from)
  end
end

# Sends a GET of path with the operations ops, and answers it with the block
# as the upstream; without a block, no request reaches the upstream.
def exchange(path, ops: {}, port: PORT, headers: {}, method: 'GET', client: nil, &answer)
  id = next_id
  done = UPSTREAM.plan(id, &answer) if answer
  log_from = log_size(LOG)
  error_log_from = log_size(ERROR_LOG)
  client ||= Client.new(port, io_timeout: LIMIT)
  status, response_headers, body, ending =
    client.stream(method, path, { 'X-Case' => id, 'X-Ops' => ops_header(ops) }.merge(headers)) { false }
  client.close
  Result.new(status, response_headers, body.b, ending, log_line(id, log_from), answer && upstream_value(done),
             error_log_from)
end

# A request whose response is the output of a handler that a filter cannot
# check: the client gets 502, as it does for a response from upstream, with
# nothing of the refused output; error_page can handle it. The filter acts
# before the first event, so seen is empty and $mruby_event_end is error.
def refused_502(path, headers, &answer)
  result = exchange(path, headers: headers, &answer)
  first_problem(expect('status', 502, result.status),
                result.body.include?('<title>502 Bad Gateway</title>') ? nil : "body #{result.body.inspect}",
                expect('ending', :complete, result.ending),
                expect('$mruby_event_end', 'error', result.log.end), expect('seen', '', result.log.seen))
end

def upstream_value(done)
  value = Timeout.timeout(LIMIT, nil, 'the upstream did not end') { done.pop }
  raise value if value.is_a?(Exception)

  value
end

# An upstream that answers with the pieces, each written by itself. The time
# between two of them lets nginx read one before the next comes.
def pieces_upstream(pieces, **options)
  lambda do |x|
    x.start(**options)
    pieces.each_with_index do |piece, i|
      sleep 0.002 if i.positive?
      x.write(piece)
    rescue SystemCallError
      # nginx closed the connection: the test looks at the response
      return x.closed_by_nginx?
    end
    x.finish
  rescue SystemCallError
    x.closed_by_nginx?
  end
end

# An upstream that answers with the body at once.
def answer_with(body, status = '200 OK', **options)
  lambda do |x|
    x.start(status, **options)
    x.write(body)
    x.finish
  rescue SystemCallError
    x.closed_by_nginx?
  end
end

# Sends the bytes of a request to nginx, and reads until the connection closes.
def raw_request(bytes)
  client = Socket.tcp('127.0.0.1', PORT)
  client.write(bytes)
  Timeout.timeout(LIMIT) { client.read }
ensure
  client&.close
end

def seen_events(seen)
  seen.split(';').map { |e| e.split(':', 2).map { |h| [h].pack('H*') } }
end

# What differs between a response and the model, or nil.
def compare(result, model, status: 200)
  problems = []
  problems << "status #{result.status}" unless result.status == status
  # the status in the log is that of the header that was sent
  problems << "$status #{result.log.status}, not #{status}" unless result.log.status.to_i == status
  problems << "ending #{result.ending}, not #{model.ending}" unless result.ending == model.ending
  problems << difference(result.body, model.body)
  ended = model.ending == :cut ? 'error' : (model.finished ? 'finish' : '')
  problems << "$mruby_event_end #{result.log.end.inspect}, not #{ended.inspect}" unless result.log.end == ended
  problems << "count #{result.log.count}, not #{model.count}" unless result.log.count.to_i == model.count
  problems << "last #{result.log.last.inspect}, not #{model.last.inspect}" unless result.log.last == model.last
  seen = seen_events(result.log.seen)
  problems << "seen #{seen.inspect}, not #{model.seen.inspect}" unless seen == model.seen
  problems.compact.empty? ? nil : problems.compact.join('; ')
end

# Where a body differs from the one that is expected, or nil.
def difference(got, want)
  return nil if got == want

  at = (0...[got.bytesize, want.bytesize].min).find { |i| got.getbyte(i) != want.getbyte(i) } ||
       [got.bytesize, want.bytesize].min
  from = [at - 20, 0].max
  "the body differs at byte #{at} (#{got.bytesize} bytes, not #{want.bytesize}): " \
    "#{got.byteslice(from, 60).inspect}, not #{want.byteslice(from, 60).inspect}"
end

# Sends a stream in pieces through path and compares it with the model.
def check(pieces, path: '/change', ops: {}, headers: {}, upstream: {}, **options)
  result = exchange(path, ops: ops, headers: headers, &pieces_upstream(pieces, **upstream))
  model = Model.new(pieces.join, ops: ops, **options)
  problem = compare(result, model)
  problem && "#{problem} for #{pieces.join.inspect} in #{pieces.map(&:bytesize).inspect} with #{ops.inspect}"
end

# Runs the block for each item, eight at a time, and reports the problems
# that it gives.
def test_all(key, items)
  queue = Queue.new
  items.each { |item| queue << item }
  queue.close
  failures = Queue.new
  Array.new(8) do
    Thread.new do
      while (item = queue.pop)
        problem = yield(item)
        failures << problem if problem
      end
    rescue StandardError => e
      failures << "#{e.class}: #{e.message}"
    end
  end.each(&:join)
  failed = failures.size
  out(key, failed.zero? ? 'ok' : "#{failed} of #{items.size} failed, first: #{failures.pop}")
end

# Runs a test that gives nil, or what differed. An exception, such as that of
# a connection that closes early, is the failure of this test only.
def test(key)
  problem = yield
  out(key, problem.nil? || problem == true ? 'ok' : problem)
rescue StandardError => e
  out(key, "#{e.class}: #{e.message}")
end

# nil, or what a value was instead.
def expect(what, expected, got)
  expected == got ? nil : "#{what}: #{got.inspect}, not #{expected.inspect}"
end

def first_problem(*problems)
  problems.compact.first
end

DELTA = "event: update\nid: 7\ndata: {\"n\":%d}\n\n"

def deltas(range)
  range.map { |n| format(DELTA, n) }
end

# The events that the tests of #finish end a stream with.
LAST = [['message_delta', '{"stop":"refusal"}'], '[DONE]'].freeze

# What error.log says about an event or a response that the filter cannot
# check: nil when it has the text at the error level.
def logged(result, text)
  line = result.errors.lines.find { |l| l.include?('the event filter cannot check') }
  return "no line in error.log, not #{text.inspect}" unless line
  return "the line in error.log is not at the error level: #{line}" unless line.include?('[error]')

  line.include?(text) ? nil : "the line in error.log is #{line.inspect}, without #{text.inspect}"
end

SPLIT_STREAMS = {
  # a byte order mark, comments before and in an event, every field, several
  # data lines, events without data and without a name, an unlisted event
  'lf' => "\xEF\xBB\xBF: ping\n\nevent: update\nid: 1\nretry: 10\n: note\ndata: a\ndata:  b\ndata\nother: x\n\n" \
          "id: 2\n\ndata: c\n\nevent: ping\ndata: d\n\n\n: end\nevent: update\ndata: e\n\n".b,
  'crlf' => "retry: 5\r\ndata: a\r\ndata: b\r\n\r\n: ping\r\n\r\nevent: update\r\nid: 2\r\ndata: c\r\n\r\n" \
            "event: ping\r\ndata: d\r\n\r\ndata: e\r\n\r\n".b,
  'cr' => "data: a\rid\r\revent: update\rdata: b\r\r: ping\revent: ping\rdata: c\r\rdata: d\r\r".b,
  # line ends of all kinds in one stream, and an event without its empty line
  'mixed' => "data: a\r\n\nevent: update\rdata: b\n\r\nid: 3\ndata: c\r\r\ndata: d\n\n" \
             "event: update\ndata: unfinished\n".b,
  # bytes that look like the start of a byte order mark
  'no_bom' => "\xEF\xBBdata: x\ndata: a\n\ndata: b\n\n".b
}.freeze

# Each method, and combinations of them, on the listed events of each stream.
SPLIT_OPS = {
  'unchanged' => {},
  'changed' => { 1 => [['delete']], 2 => [['data', "x\ny"], ['insert', 'i', ['n', 'j']]], 3 => [['data', '']] },
  'changed_other' => { 1 => [['data', 'x']], 2 => [['insert', 'i'], ['delete'], ['insert', 'j']],
                       3 => [['insert', 'k']], 4 => [['delete']] },
  'finish' => { 2 => [['insert', 'i'], ['finish', *LAST]] },
  'raise' => { 2 => [['insert', 'i'], ['raise']] }
}.freeze

# The splits of a stream for the way with this index: all of them, or those of
# FEWER above.
def splits_of(stream, way)
  at = (0..stream.bytesize).select do |i|
    !FEWER || i % (SPLIT_OPS.size + 1) == way || [i - 1, i].any? { |j| j >= 0 && ["\r", "\n"].include?(stream[j]) }
  end
  at.map { |i| [stream.byteslice(0, i), stream.byteslice(i..)].reject(&:empty?) } << stream.each_char.to_a
end

def run_splits
  SPLIT_STREAMS.each do |name, stream|
    SPLIT_OPS.each_with_index do |(how, ops), way|
      test_all("#{name}_#{how}", splits_of(stream, way)) { |pieces| check(pieces, ops: ops) }
    end
    # an exception with on_error=pass
    test_all("#{name}_raise_pass", splits_of(stream, SPLIT_OPS.size)) do |pieces|
      check(pieces, path: '/change_pass', ops: SPLIT_OPS['raise'], pass: true)
    end
  end
end

def run_fuzz
  seed = (ENV['EVENT_CHANGE_SEED'] || Random.new_seed % 1_000_000_007).to_i
  total = (ENV['EVENT_CHANGE_FUZZ'] || 300).to_i
  random = Random.new(seed)
  pick = ->(list) { list[random.rand(list.size)] }
  paths = { '/change' => {}, '/change_pass' => { pass: true }, '/buffered' => {}, '/tiny' => { max_size: 64 },
            '/tiny_pass' => { max_size: 64, pass: true }, '/tiny_update' => { max_size: 64, listed: %w[update] } }
  values = ['', ' ', 'a', ' b c', '{"x":1}', 'é', "nul\0", 'y' * 40, 'z' * 90]
  streams = Array.new(total) do
    stream = +''.b
    stream << BOM if random.rand(8).zero?
    random.rand(1..12).times do
      random.rand(0..5).times do
        stream << case random.rand(9)
                  when 0 then "event:#{pick.call([' update', ' ping', '', ' message', " #{'n' * 257}"])}".b
                  when 1, 2, 3, 4 then "data:#{pick.call(values)}".b
                  when 5 then "id: #{pick.call(values)}".b
                  when 6 then pick.call(%w[data event retry id retry:5 even other]).b
                  when 7 then ":#{pick.call(values)}".b
                  else "#{pick.call(%w[x evenx events datax])}:#{pick.call(values)}".b
                  end
        stream << pick.call(["\n", "\n", "\r\n", "\r"])
      end
      stream << pick.call(["\n", "\n", "\r\n", "\r"])
    end
    stream = stream.byteslice(0, random.rand(stream.bytesize + 1)) if random.rand(4).zero?
    ops = {}
    random.rand(0..4).times do
      list = Array.new(random.rand(1..3)) do
        event = -> { [pick.call(["a\nb", '', "c\r\n\rd", 'e']), [pick.call([nil, '', 'n']), 'f']][random.rand(2)] }
        case random.rand(12)
        when 0, 1, 2 then ['data', pick.call(["a\nb", '', 'c' * 200])]
        when 3, 4, 5 then ['delete']
        when 6, 7, 8, 9 then ['insert', *Array.new(random.rand(0..3)) { event.call }]
        when 10 then ['finish', *Array.new(random.rand(0..3)) { event.call }]
        else ['raise']
        end
      end
      ops[random.rand(5).zero? ? '*' : random.rand(1..6)] = list
    end
    cuts = Array.new(random.rand(0..6)) { random.rand(stream.bytesize + 1) }.sort
    pieces = [0, *cuts].zip([*cuts, stream.bytesize]).map { |a, b| stream.byteslice(a...b) }.reject(&:empty?)
    [pick.call(paths.keys), pieces, ops]
  end
  test_all('fuzz', streams) do |(path, pieces, ops)|
    problem = check(pieces, path: path, ops: ops, **paths[path])
    problem && "seed #{seed}, #{path}: #{problem}"
  end
end

def run_methods
  # Line ends in data, and data that looks like fields, arrive as the data of
  # one event: the reader below follows the HTML Standard.
  texts = { 'lf' => "a\nb", 'cr' => "a\rb", 'crlf' => "a\r\nb", 'empty_line' => "a\n\nb",
            'field' => "a\nevent: x\ndata: y",
            'end' => "a\n", 'only' => "\n", 'empty' => '', 'space' => ' a', 'nul' => "a\0b", 'colon' => ': a' }
  texts.each do |key, text|
    test("data_#{key}") do
      stream = "event: update\r\nid: 1\r\ndata: old\r\n\r\ndata: next\n\n"
      ops = { 1 => [['data', text]], 2 => [['insert', [nil, text], ['', text], ['n', text]], ['delete']] }
      result = exchange('/change', ops: ops, &pieces_upstream([stream]))
      text = text.gsub(/\r\n|\r/, "\n").b
      got = events_of(result.body)
      first_problem(compare(result, Model.new(stream, ops: ops)),
                    expect('the events', [['update', text], ['message', text], ['message', text], ['n', text]], got))
    end
  end

  test('reads_the_original') do
    stream = "event: update\ndata: old\n\n"
    ops = { 1 => [['data', 'new'], ['read'], ['delete'], ['read']] }
    body = "data: name=update data=old\n\n" * 2
    result = exchange('/change', ops: ops, &pieces_upstream([stream]))
    expect('the body', body, result.body)
  end

  long = 'n' * 256
  test('name_256_bytes') { check(["data: a\n\n"], ops: { 1 => [['insert', [long, 'x']]] }) }

  # Arguments that the methods refuse: what they raise, and nothing of the
  # call is sent. "insert" and "finish" get a good event first.
  { 'name_cr' => [["a\rb", 'x'], 'ArgumentError'], 'name_lf' => [["a\nb", 'x'], 'ArgumentError'],
    'name_nul' => [["a\0b", 'x'], 'ArgumentError'], 'name_257_bytes' => [["#{long}n", 'x'], 'ArgumentError'],
    'array_1' => [['x'], 'ArgumentError'], 'array_3' => [%w[a b c], 'ArgumentError'],
    'nil' => [nil, 'TypeError'], 'integer' => [1, 'TypeError'], 'hash' => [{ 'a' => 1 }, 'TypeError'],
    'data_nil' => [['a', nil], 'TypeError'], 'name_integer' => [[1, 'x'], 'TypeError'] }.each do |key, (arg, error)|
    %w[insert finish data].each do |method|
      next if method == 'data' && arg.is_a?(Array)

      test("#{method}_#{key}") do
        stream = "data: a\n\ndata: b\n\n"
        result = exchange('/change', headers: { 'X-Bad' => JSON.generate([method, arg]) }, &pieces_upstream([stream]))
        parts = events_of(result.body)
        first_problem(expect('ending', :complete, result.ending),
                      expect('the number of events', 3, parts.size),
                      expect('the exception', error, parts[0][1][/\A\w+/]),
                      expect('the body after it', "data: a\n\ndata: b\n\n", result.body.split("\n\n", 2)[1]))
      end
    end
  end

  # In a filter that only reads, and outside a filter.
  want = %w[data= delete insert finish]
  test('without_change') do
    stream = "data: a\n\n"
    result = exchange('/reads', &pieces_upstream([stream]))
    lines = result.errors.lines.grep(/event_change_reads /).map { |l| l[/event_change_reads (.*?)(?:, client|$)/, 1] }
    first_problem(expect('the body', stream, result.body), expect('the methods', want, lines.map { |l| l[/\A[^:]+/] }),
                  lines.all? { |l| l.include?('RuntimeError') && l.include?('"change"') } ? nil : lines.inspect)
  end
  test('without_change_yield') do
    result = exchange('/reads_yield', &pieces_upstream(["data: a\n\ndata: b\n\n"]))
    first_problem(expect('the body', "data: a\n\ndata: b\n\n", result.body),
                  expect('the status in the log', '200', result.log.status))
  end
  test('outside_a_filter') do
    result = exchange('/outside')
    lines = result.body.lines.map(&:chomp)
    raised = lines.all? { |l| l.include?('RuntimeError') && l.include?('Nginx::Filter::Event#') }
    first_problem(expect('the methods', want, lines.map { |l| l[/\A[^:]+/] }), raised ? nil : lines.inspect)
  end
end

# The events of a stream as a client reads them by the HTML Standard.
def events_of(stream)
  events = []
  name = data = nil
  stream.b.sub(/\A#{BOM}/n, '').scan(/([^\r\n]*)(?:\r\n|\r|\n)/n) do |(line)|
    if line.empty?
      events << [name.to_s.empty? ? 'message' : name, data.chomp("\n")] if data
      name = data = nil
      next
    end
    field, value = line.include?(':') ? line.split(':', 2) : [line, '']
    value = value.byteslice(1..) if value.start_with?(' ')
    name = value if field == 'event'
    data = "#{data}#{value}\n".b if field == 'data'
  end
  events
end

def run_finish
  # The end in the middle of a stream whose rest never comes: the client gets
  # the last chunk, and the connection to the upstream is closed.
  { 'unbuffered' => '/change', 'buffered' => '/buffered', 'until_close' => '/until_close' }.each do |key, path|
    { 'chunked' => {}, 'length' => { length: 1_000_000 }, 'close' => { length: :close } }.each do |framing, options|
      next if path == '/until_close' && framing == 'chunked'

      test("#{key}_#{framing}") do
        ops = { 2 => [['finish', *LAST]] }
        # With proxy_buffering on, nginx passes a response that is not chunked
        # on by the buffer.
        stream = deltas(path == '/change' ? 1..3 : 1..3000).join
        result = exchange(path, ops: ops) do |x|
          x.start(**options)
          x.write(stream)
          x.closed_by_nginx?
        end
        first_problem(compare(result, Model.new(stream, ops: ops)),
                      expect('the upstream saw its connection closed', true, result.upstream))
      end
    end
  end

  # The connection of the client is used again, and the next request opens a
  # connection to the upstream of its own.
  test('client_connection') do
    ops = { 2 => [['finish', *LAST]] }
    client = Client.new(PORT, io_timeout: LIMIT)
    used = []
    bodies = Array.new(3) do
      id = next_id
      done = UPSTREAM.plan(id) do |x|
        used << x.connection
        x.start
        x.write(deltas(1..3).join)
        x.closed_by_nginx?
      end
      _, _, body, alive = client.request('GET', '/change', { 'X-Case' => id, 'X-Ops' => ops_header(ops) })
      [body.b, alive, upstream_value(done)]
    end
    client.close
    want = Model.new(deltas(1..3).join, ops: ops).body
    first_problem(expect('three responses on one connection', [[want, true, true]] * 3, bodies),
                  expect('the connections to the upstream', 3, used.uniq.size))
  end

  # nginx had read the end of the upstream's response: its connection is kept
  # and used for the next request.
  { 'unbuffered' => '/change', 'buffered' => '/buffered' }.each do |key, path|
    test("upstream_end_in_the_same_read_#{key}") do
      ops = { 2 => [['finish', *LAST]] }
      stream = deltas(1..3).join
      used = []
      answer = lambda do |x|
        used << x.connection
        x.start
        x.sock.write("#{x.frame(stream)}0\r\n\r\n")
      end
      results = Array.new(2) { exchange(path, ops: ops, &answer) }
      first_problem(*results.map { |r| compare(r, Model.new(stream, ops: ops)) },
                    expect('the connections to the upstream', 1, used.uniq.size))
    end
  end

  # The upstream closes its connection in the middle of the response, right
  # after the event for which the code ends it: the end that the code gave
  # holds. In "reset", the close is a reset.
  { 'chunked' => {}, 'length' => { length: 1_000_000 }, 'reset' => {} }.each do |how, options|
    { 'unbuffered' => '/change', 'buffered' => '/buffered' }.each do |key, path|
      test("upstream_cut_#{how}_#{key}") do
        ops = { 2 => [['finish', *LAST]] }
        stream = deltas(1..3).join
        result = exchange(path, ops: ops) do |x|
          x.cork unless how == 'reset'
          x.start(**options)
          x.write(stream)
          x.close(reset: how == 'reset')
        end
        compare(result, Model.new(stream, ops: ops))
      end
    end
  end

  # With proxy_pass_trailers, nginx goes on reading an upstream after the last
  # chunk until the trailers end. The second stream of a page ends while its
  # last events wait for the first one, and its upstream then sends the last
  # chunk and never the end of the trailers.
  test('trailers_that_do_not_end') do
    ops = { 2 => [['finish', *LAST]] }
    stream = deltas(1..2).join
    last_chunk = Queue.new
    result = exchange('/two_trailers.shtml', ops: ops) do |x|
      first = x.head.include?('/first')
      Timeout.timeout(LIMIT) { last_chunk.pop } if first
      x.start
      x.write(stream)
      unless first
        sleep 0.3
        x.sock.write("0\r\n")
        sleep 0.3
        last_chunk << true
      end
      x.closed_by_nginx?
    end
    part = Model.new(stream, ops: ops).body
    first_problem(expect('status', 200, result.status), expect('ending', :complete, result.ending),
                  difference(result.body, "before|#{part}|#{part}|after".b),
                  expect('a timeout of the upstream', false, result.errors.include?('upstream timed out')))
  end

  # Events after the last one, in the same read and in later ones: the code
  # does not run for them, and the client gets nothing of them.
  test('events_after_it') { check([deltas(1..5).join], ops: { 1 => [['finish', *LAST]] }) }
  test('without_events') { check([deltas(1..3).join], ops: { 2 => [['finish']] }) }
  test('only_event') { check([deltas(1..1).join], ops: { 1 => [['finish']] }) }

  test('the_last_decision_counts') do
    first_problem(check([deltas(1..3).join], ops: { 1 => [['finish', 'x'], ['delete']] }),
                  check([deltas(1..3).join], ops: { 1 => [['finish', 'x'], ['data', 'y']] }),
                  check([deltas(1..3).join], ops: { 1 => [['data', 'y'], ['finish', 'x']] }),
                  check([deltas(1..3).join], ops: { 1 => [['finish', 'x'], ['finish', 'y']] }))
  end

  # Without an upstream: a content handler and a file.
  { 'handler' => '/handler', 'file' => '/event_change.sse' }.each do |key, path|
    test("without_upstream_#{key}") do
      stream = path == '/handler' ? deltas(1..4).join : File.binread(File.join(PREFIX, 'html/event_change.sse'))
      { 'unchanged' => {}, 'finish' => { 2 => [['finish', *LAST]] },
        'data' => { '*' => [['data', 'x']] } }.map do |how, ops|
        problem = compare(exchange(path, ops: ops, headers: { 'X-Stream' => hex(stream) }), Model.new(stream, ops: ops))
        problem && "#{how}: #{problem}"
      end.compact.first
    end
  end
end

def run_errors
  text = deltas(1..3).join
  gzip = Zlib.gzip(text)
  encoded = { headers: { 'Content-Encoding' => 'gzip' } }
  part = { headers: { 'Content-Range' => "bytes 0-#{text.bytesize - 1}/#{text.bytesize + 1}" } }
  # Several ranges of a stream, as nginx sends them: the media type of the
  # stream is in the body only.
  ranges = "\r\n--1\r\nContent-Type: text/event-stream\r\nContent-Range: bytes 0-1/100\r\n\r\n#{text}\r\n--1--\r\n"
  parts = { type: 'Multipart/ByteRanges; boundary=1', headers: { 'X-Ranges' => '2' } }

  # The filter cannot check the response, which it knows from the header: the
  # client gets 502, or the response as it came.
  { 'compressed' => [gzip, ['200 OK'], encoded, 'proxy_set_header Accept-Encoding ""', 'content-encoding'],
    'part' => [text, ['206 Partial Content'], part, 'status 206', 'content-range'],
    'parts' => [ranges, ['206 Partial Content'], parts, 'multipart/byteranges', 'x-ranges'] }.each do |key, values|
    body, status, options, reason, header = values
    answer = lambda do |x|
      x.start(*status, **options)
      x.write(body)
      x.closed_by_nginx?
    end
    whole = lambda do |x|
      x.start(*status, **options)
      x.write(body)
      x.finish
    end
    test("#{key}_stop") do
      result = exchange('/change', &answer)
      first_problem(expect('status', 502, result.status), expect(header, nil, result.headers[header]),
                    expect('the content type', 'text/html', result.headers['content-type']),
                    result.body.include?('<title>502 Bad Gateway</title>') ? nil : "body #{result.body.inspect}",
                    expect('ending', :complete, result.ending),
                    expect('$mruby_event_end', 'error', result.log.end), logged(result, reason),
                    expect('the upstream saw its connection closed', true, result.upstream))
    end
    test("#{key}_stop_error_page") do
      result = exchange('/fallback', &answer)
      first_problem(expect('status', 503, result.status), expect(header, nil, result.headers[header]),
                    expect('body', '{"error":"unchecked"}', result.body),
                    expect('ending', :complete, result.ending))
    end
    test("#{key}_stop_error_page_text") do
      result = exchange('/fallback_text', &answer)
      first_problem(expect('status', 503, result.status), expect('body', "data: unchecked\n\n", result.body),
                    expect('seen', '', result.log.seen), expect('$mruby_event_end', 'error', result.log.end))
    end
    test("#{key}_pass") do
      result = exchange('/change_pass', &whole)
      first_problem(expect('status', status[0].to_i, result.status), expect('body', body.b, result.body),
                    expect(header, options[:headers].values[0], result.headers[header]),
                    expect('$mruby_event_end', '', result.log.end), expect('seen', '', result.log.seen),
                    logged(result, reason))
    end
  end
  test('parts_head') do
    id = next_id
    done = UPSTREAM.plan(id) { |x| x.start('206 Partial Content', length: 1000, **parts) }
    raw = raw_request("HEAD /change HTTP/1.1\r\nHost: localhost\r\nX-Case: #{id}\r\nConnection: close\r\n\r\n")
    upstream_value(done)
    first_problem(expect('status', '206', raw[/\AHTTP\S+ (\d+)/, 1]),
                  expect('the length', '1000', raw[/^Content-Length: (\d+)/, 1]),
                  expect('$mruby_event_end', '', log_line(id).end))
  end
  test('multipart_other') do
    # a response with the same media type that is not a part of another
    result = exchange('/change', &answer_with(ranges, **parts))
    first_problem(expect('status', 200, result.status), expect('body', ranges.b, result.body),
                  expect('$mruby_event_end', '', result.log.end))
  end

  # The 502 has nothing of the refused response: none of its headers, neither
  # in the page of nginx nor in one of error_page.
  named = { 'Cache-Control' => 'public, max-age=600', 'Set-Cookie' => 'a=b', 'ETag' => '"a"', 'X-Other' => 'x',
            'Last-Modified' => 'Mon, 21 Dec 2026 00:00:00 GMT', 'Link' => '</a>; rel=preload', 'Vary' => 'Origin',
            'Expires' => 'Wed, 23 Dec 2026 00:00:00 GMT', 'Content-Disposition' => 'attachment',
            'Content-Encoding' => 'br' }
  { 'page' => ['/change', 502, []], 'error_page' => ['/fallback', 503, []],
    'error_page_text' => ['/fallback_text', 503, []],
    'add_header' => ['/cached', 502, ['x-cache']] }.each do |key, (path, status, more)|
    test("headers_of_the_502_#{key}") do
      result = exchange("#{path}/#{next_id}", &answer_with('x', headers: named))
      expect('status and headers', [status, (%w[server date content-type content-length connection] + more).sort],
             [result.status, (result.headers.keys | %w[connection]).sort])
    end
  end
  test('headers_of_the_502_sub_request') do
    result = exchange('/sub_request', &answer_with('x', headers: named))
    first_problem(expect('the status and the body of the response of the subrequest', '502|', result.body),
                  expect('the headers of the upstream', [],
                         result.headers['x-names'].downcase.split(',') & named.keys.map(&:downcase)))
  end

  # The page of error_page is a stream itself: its filter reads it, and refuses
  # it like any other response.
  test('error_page_stream') do
    result = exchange('/fallback_stream', ops: { '*' => [['data', 'changed']] }, &answer_with('x', **encoded))
    first_problem(expect('status', 503, result.status), expect('body', "event: update\ndata: changed\n\n", result.body),
                  expect('ending', :complete, result.ending), expect('$mruby_event_end', '', result.log.end))
  end
  given = { 'X-Stream' => hex(text) }
  test('error_page_stream_refused') do
    result = exchange('/fallback_upstream', headers: given.merge('X-Encoding' => 'br'), &answer_with('x', **encoded))
    first_problem(expect('status', 502, result.status), expect('the encoding', nil, result.headers['content-encoding']),
                  result.body.include?('<title>502 Bad Gateway</title>') ? nil : "body #{result.body.inspect}",
                  expect('ending', :complete, result.ending), expect('$mruby_event_end', 'error', result.log.end))
  end
  # The page has a filter that only reads, here that of its server.
  { 'text' => 'unchecked', 'named' => 'unchecked', 'handler' => 'unchecked',
    'stream' => "data: unchecked\n\n" }.each do |page, body|
    test("error_page_reads_#{page}") do
      result = exchange("/#{page}", headers: { 'Host' => 'reads.example.com' }, &answer_with('x', **encoded))
      first_problem(expect('status', 503, result.status), expect('body', body, result.body),
                    expect('ending', :complete, result.ending))
    end
  end
  # The page of nginx, whose header an mruby body filter holds back.
  test('page_through_a_body_filter') do
    result = exchange('/page_filter', &answer_with('x', **encoded))
    first_problem(expect('status', 502, result.status), expect('body', 'filtered: 502 Bad Gateway', result.body),
                  expect('ending', :complete, result.ending))
  end

  # The output of a handler that a filter cannot check: the client gets 502,
  # as it does for a response from upstream, which error_page can handle.
  test('error_page_handler_refused') do
    refused_502('/fallback_stream', { 'X-Encoding' => 'br' }, &answer_with('x', **encoded))
  end
  { 'encoding' => { 'X-Encoding' => 'br' }, 'status' => { 'X-Status' => '206' },
    'status_first' => { 'X-Status-First' => '206' },
    'parts' => { 'X-Status' => '206', 'X-Type' => 'multipart/byteranges; boundary=1' } }.each do |key, headers|
    %w[/handler /access_handler].each do |path|
      test("#{path.delete('/')}_#{key}_stop") { refused_502(path, given.merge(headers)) }
    end
    # error_page catches the 502 and sends its page in its place.
    test("handler_fallback_#{key}_stop") do
      result = exchange('/handler_fallback', headers: given.merge(headers))
      first_problem(expect('status', 503, result.status), expect('body', '{"error":"unchecked"}', result.body),
                    expect('ending', :complete, result.ending))
    end
    test("handler_#{key}_pass") do
      result = exchange('/handler_pass', headers: given.merge(headers))
      first_problem(expect('status', headers['X-Encoding'] ? 200 : 206, result.status),
                    expect('the ETag', '"handler"', result.headers['etag']), expect('body', text.b, result.body),
                    expect('ending', :complete, result.ending), expect('$mruby_event_end', '', result.log.end))
    end
    # In a subrequest the 502 reaches the parent: a page embeds its body, and
    # the handler of a request sends its status and a bar.
    test("page_handler_#{key}_stop") do
      result = exchange('/page_handler.shtml', headers: given.merge(headers))
      first_problem(expect('status', 200, result.status),
                    result.body.start_with?('before|') && result.body.end_with?('|after') ? nil : "body #{result.body.inspect}",
                    result.body.include?('<title>502 Bad Gateway</title>') ? nil : "body #{result.body.inspect}")
    end
    test("sub_request_handler_#{key}_stop") do
      result = exchange('/sub_request_handler', headers: given.merge(headers))
      first_problem(expect('status', 200, result.status), expect('body', '502|', result.body))
    end
  end
  { 'encoding' => ['200 OK', { headers: { 'Content-Encoding' => 'br' } }], 'status' => ['206 Partial Content', part],
    'parts' => ['206 Partial Content', parts] }.each do |key, (status, options)|
    test("relay_#{key}_stop") do
      refused_502('/relay', options[:type] ? { 'X-Type' => options[:type] } : {},
                  &answer_with(key == 'parts' ? ranges : text, status, **options))
    end
  end
  test('relay') do
    ops = { 1 => [['delete']], 2 => [['data', 'x']] }
    compare(exchange('/relay', ops: ops, &answer_with(text)), Model.new(text, ops: ops))
  end

  test('identity') do
    check([text], ops: { 1 => [['delete']] }, upstream: { headers: { 'Content-Encoding' => 'Identity' } })
  end

  # An exception, a wait and too large an event after the header is sent. The
  # events before go out: those of the same read, and those of an earlier
  # one, whose client has them before the failure.
  { 'raise' => [{ 3 => [['insert', 'i'], ['data', 'x'], ['raise']] }, deltas(1..5), {}, 'its code failed'],
    'yield' => [{ 3 => [['yield']] }, deltas(1..5), {}, 'its code failed'],
    'first_event' => [{ 1 => [['raise']] }, deltas(1..2), {}, 'its code failed'],
    'larger' => [{}, [*deltas(1..2), "event: update\ndata: #{'x' * 200}\n\n", *deltas(3..4)], { max_size: 64 },
                 'the event "update": it is larger than max_size'],
    'larger_without_a_name' => [{}, [*deltas(1..2), "data: #{'x' * 200}\nevent: ping\n\n", *deltas(3..4)],
                                { max_size: 64 }, 'the event "message": it is larger than max_size'],
    'renamed' => [{}, [*deltas(1..2), "event: ping\ndata: a\nevent: update\ndata: b\n\n", *deltas(3..4)], {},
                  'the event "update": a part of it went on under another name'] }.each do |key, values|
    ops, events, options, reason = values
    path = options[:max_size] ? '/tiny' : '/change'
    oversize = { 'larger' => 'update', 'larger_without_a_name' => 'message' }.fetch(key, '')
    { 'one_read' => [events.join], 'reads' => events }.each do |how, pieces|
      test("#{key}_stop_#{how}") do
        result = exchange(path, ops: ops) do |x|
          x.start
          pieces.each { |p| x.write(p) }
          x.closed_by_nginx?
        rescue SystemCallError
          true
        end
        first_problem(compare(result, Model.new(events.join, ops: ops, **options)), logged(result, reason),
                      expect('the upstream saw its connection closed', true, result.upstream),
                      expect('$mruby_event_oversize', oversize, result.log.oversize))
      end
      test("#{key}_pass_#{how}") do
        result = exchange("#{path}_pass", ops: ops, &pieces_upstream(pieces))
        first_problem(compare(result, Model.new(events.join, ops: ops, pass: true, **options)), logged(result, reason))
      end
    end
  end

  # An unlisted event larger than max_size goes on, and so does an event
  # without a name when message is not listed; its first bytes arrive before
  # its end.
  { 'unlisted' => ['/tiny', "event: ping\ndata: "],
    'without_a_name' => ['/tiny_update', 'data: '] }.each do |key, (path, head)|
    test("larger_#{key}_goes_on") do
      gate = Queue.new
      id = next_id
      done = UPSTREAM.plan(id) do |x|
        x.start
        x.write("#{head}#{'x' * 100}")
        gate.pop
        x.write("#{'y' * 100}\n\nevent: update\ndata: z\n\n")
        x.finish
      end
      client = Client.new(PORT, io_timeout: LIMIT)
      status, _, body, ending = client.stream('GET', path, { 'X-Case' => id }) do |b|
        gate << true if b.b == "#{head}#{'x' * 100}" && gate.empty?
        false
      end
      upstream_value(done)
      first_problem(expect('status', 200, status), expect('ending', :complete, ending),
                    expect('body', "#{head}#{'x' * 100}#{'y' * 100}\n\nevent: update\ndata: z\n\n".b, body.b),
                    expect('count', '2', log_line(id).count))
    end
  end

  # The header does not wait for the first event to be complete.
  test('header_before_the_first_event') do
    gate = Queue.new
    id = next_id
    done = UPSTREAM.plan(id) do |x|
      x.start
      x.write('event: update')
      gate.pop
      x.write("\ndata: a\n\n")
      x.finish
    end
    sock = late_client('/change', id)
    raw = +''.b
    until raw.include?("\r\n\r\n")
      next gate << true unless sock.wait_readable(LIMIT)

      raw << sock.readpartial(4096)
    end
    head = raw.dup
    gate << true
    _, body, ending = read_late(sock, raw)
    upstream_value(done)
    first_problem(expect('the bytes after the header', '', head.split("\r\n\r\n", 2)[1]),
                  expect('ending', :complete, ending), expect('body', "event: update\ndata: a\n\n".b, body))
  end

  # What is held and what is not: a comment, the events before an event that
  # is not complete, and nothing of that event.
  test('held_until_complete') do
    gate = Queue.new
    id = next_id
    done = UPSTREAM.plan(id) do |x|
      x.start
      x.write(": ping\n#{deltas(1..1)[0]}event: update\ndata: a")
      gate.pop
      x.write("\n\n")
      x.finish
    end
    client = Client.new(PORT, io_timeout: LIMIT)
    steps = []
    _, _, body, = client.stream('GET', '/change', { 'X-Case' => id }) do |b|
      steps << b.b.dup
      gate << true if steps.size == 1
      false
    end
    upstream_value(done)
    first_problem(expect('the first part', ": ping\n#{deltas(1..1)[0]}".b, steps[0]),
                  expect('body', ": ping\n#{deltas(1..1)[0]}event: update\ndata: a\n\n".b, body.b))
  end
end

# A connection to nginx with a small receive buffer, whose response the test
# reads when it wants to.
def late_client(path, id, headers = {})
  sock = Socket.new(:INET, :STREAM)
  sock.setsockopt(Socket::SOL_SOCKET, Socket::SO_RCVBUF, 16_384)
  sock.connect(Socket.sockaddr_in(PORT, '127.0.0.1'))
  lines = { 'Host' => 'localhost', 'X-Case' => id, 'X-Quiet' => '1', 'Connection' => 'close' }.merge(headers)
  sock.write("GET #{path} HTTP/1.1\r\n#{lines.map { |k, v| "#{k}: #{v}\r\n" }.join}\r\n")
  sock
end

# Reads the response of a late client to its end, after the bytes of it that
# raw has: [status, body, ending].
def read_late(sock, raw = +''.b)
  begin
    loop do
      raise 'the response did not go on' unless sock.wait_readable(LIMIT)

      raw << sock.readpartial(1 << 20)
    end
  rescue EOFError
    nil
  end
  head, chunks = raw.split("\r\n\r\n", 2)
  body = +''.b
  pos = 0
  ending = loop do
    line_end = chunks.index("\r\n", pos)
    break :cut unless line_end

    size = chunks[pos...line_end].to_i(16)
    break :complete if size.zero?

    body << chunks.byteslice(line_end + 2, size)
    pos = line_end + 2 + size + 2
  end
  [head[/\AHTTP\S+ (\d+)/, 1].to_i, body, ending]
ensure
  sock.close
end

def run_slow
  # 32 MB of events (12 MB with FEWER), for a client that reads nothing at first: nginx stops
  # reading the upstream long before the end, and then all of it arrives. For
  # /buffered, nginx itself reads all of it and writes it to a temporary file.
  # Each 8 bytes of the data tell where they are, so that bytes that came from
  # a buffer that nginx had used again are seen.
  size = 32 * 1024
  total = FEWER ? 384 : 1024
  # The upstream has to stop before it has written this many events: what the
  # buffers of the sockets and of nginx hold is at most about 10 MB.
  before = FEWER ? total : total / 2
  number = ->(n) { n.to_s.rjust(8, '0') }
  numbers = (0...8192).map(&number).join
  event = ->(n, name = 'update') { "event: #{name}\ndata: #{number.call(n)}#{numbers.byteslice(n * 8, size)}\n\n" }
  # A listed event of this size is copied, and one that is not listed goes on
  # in the buffers of the upstream.
  { 'unlisted' => [{}, ->(n) { event.call(n, 'other') }, ->(n) { event.call(n, 'other') }],
    'unchanged' => [{}, event, event],
    'changed' => [{ '*' => [['insert', 'i'], ['repeat', size / 8]] }, event,
                  ->(n) { "data: i\n\nevent: update\ndata: #{number.call(n) * (size / 8)}\n\n" }]
  }.each do |key, (ops, given, written)|
    want = +''.b
    total.times { |n| want << written.call(n) }
    %w[/change /buffered /buffered_memory].map do |path|
      Thread.new do
        test("late_#{key}#{path.tr('/', '_')}") do
          id = next_id
          sent = 0
          done = UPSTREAM.plan(id) do |x|
            x.sock.setsockopt(Socket::SOL_SOCKET, Socket::SO_SNDBUF, 65_536)
            x.start(length: :close)
            total.times do |n|
              x.write(given.call(n))
              sent = n + 1
            end
            x.sock.close
          end
          sock = late_client(path, id, 'X-Ops' => ops_header(ops))
          # until the upstream cannot write for a second
          last = -1
          wait_for('the upstream stops') do
            same = sent == last
            last = sent
            sleep 1 unless same
            same && sent.positive?
          end
          stopped = sent
          status, body, ending = read_late(sock)
          upstream_value(done)
          early = stopped < before || path == '/buffered'
          first_problem(expect('status', 200, status), expect('ending', :complete, ending),
                        early ? nil : "the upstream wrote #{stopped} of #{total} events", difference(body, want))
        end
      end
    end.each(&:join)
  end

  # The second of two streams in a page, which nginx keeps until the first one
  # ended: nginx stops reading its upstream as well, also when the events that
  # the code makes are much smaller than the ones that came.
  { 'large' => size / 8, 'small' => 1 }.each do |key, times|
    test("second_part_of_a_page_#{key}") do
      sent = 0
      stopped = nil
      changed = ->(n) { "event: update\ndata: #{number.call(n) * times}\n\n" }
      result = exchange('/two.shtml', ops: { '*' => [['repeat', times]] }, headers: { 'X-Quiet' => '1' }) do |x|
        x.sock.setsockopt(Socket::SOL_SOCKET, Socket::SO_SNDBUF, 65_536)
        x.start
        if x.head.include?('/first')
          x.write(event.call(0))
          last = -1
          wait_for('the upstream of the second part stops') do
            same = sent == last
            last = sent
            sleep 1 unless same
            same && sent.positive?
          end
          stopped = sent
        else
          total.times do |n|
            x.write(event.call(n))
            sent = n + 1
          end
        end
        x.finish
      end
      want = +"before|#{changed.call(0)}|".b
      total.times { |n| want << changed.call(n) }
      want << '|after'
      first_problem(expect('status', 200, result.status), expect('ending', :complete, result.ending),
                    stopped < before ? nil : "the upstream wrote #{stopped} of #{total} events",
                    difference(result.body, want))
    end
  end

  # #finish, and a failure, with bytes before them that wait for the client:
  # they arrive, and then the last events, or the cut.
  { 'finish' => ['finish', *LAST], 'raise' => ['raise'] }.each do |key, op|
    %w[/change /buffered].each do |path|
      test("late_#{key}#{path.tr('/', '_')}") do
        id = next_id
        ops = { 200 => [op] }
        stream = +''.b
        300.times { |n| stream << event.call(n) }
        done = UPSTREAM.plan(id) do |x|
          x.start
          stream.scan(/.{1,60000}/mn) { |piece| x.write(piece) }
          x.closed_by_nginx?
        rescue SystemCallError
          true
        end
        sock = late_client(path, id, 'X-Ops' => ops_header(ops))
        sleep 1
        status, body, ending = read_late(sock)
        model = Model.new(stream, ops: ops)
        first_problem(expect('status', 200, status), expect('ending', model.ending, ending),
                      difference(body, model.body),
                      expect('$mruby_event_end', key == 'finish' ? 'finish' : 'error', log_line(id).end),
                      expect('the upstream saw its connection closed', true, upstream_value(done)))
      end
    end
  end

  # The same with bytes that nginx has not written when the code runs: the
  # event comes in one read with those before it.
  { 'finish' => ['finish', *LAST], 'raise' => ['raise'] }.each do |key, op|
    %w[/parts /parts_buffered].each do |path|
      test("#{path.delete('/')}_#{key}") do
        ops = { 4 => [op] }
        stream = (1..5).map { |n| "event: update\ndata: #{number.call(n) * 100}\n\n" }.join
        result = exchange(path, ops: ops, headers: { 'X-Quiet' => '1' }) do |x|
          x.start
          x.write(stream)
          x.closed_by_nginx?
        end
        model = Model.new(stream, ops: ops)
        first_problem(expect('status', 200, result.status), expect('ending', model.ending, result.ending),
                      difference(result.body, model.body),
                      expect('the upstream saw its connection closed', true, result.upstream))
      end
    end
  end
end

def run_memory
  # The request pool of a long stream does not grow: its blocks and its large
  # allocations after the 100th event and after the last one, which the code
  # inserts there as an event. The events are changed in every way, and every
  # fifth is larger than the buffers of nginx and than the blocks that the
  # filter keeps. An allocation for each event of one kind would add 580
  # large ones (180 with FEWER), or two blocks and more. nginx keeps some small structures for
  # the output that waits, which it uses again, and may need a few more of them
  # later: one more block when the last one has no room for them. In a build with
  # NGX_DEBUG_PALLOC (the sanitizer cell of CI), each counts as a large
  # allocation.
  ways = %w[send data delete insert insert_data]
  events = (1..(FEWER ? 1000 : 3000)).map { |n| "event: update\ndata: #{ways[n % 5]} #{'x' * ((n / 5 % 5).zero? ? 70_000 : 200)}\n\n" }
  events << "event: update\ndata: end\n\n"
  { 'unbuffered' => '/pool', 'buffered' => '/pool_buffered' }.each do |key, path|
    test("pool_#{key}") do
      result = exchange(path, headers: { 'X-Quiet' => '1' }) do |x|
        x.start
        events.join.scan(/.{1,30011}/mn) { |piece| x.write(piece) }
        x.finish
      end
      got = events_of(result.body)
      want = events.flat_map do |event|
        way, rest = event[/data: (.*)\n\n/, 1].split(' ', 2)
        changed = ['update', "changed #{rest}"]
        same = ['update', [way, rest].compact.join(' ')]
        { 'send' => [same], 'data' => [changed], 'delete' => [], 'insert' => [%w[message i], same],
          'insert_data' => [%w[message i], changed], 'end' => [same] }.fetch(way)
      end
      pools = got.select { |name, _| name == 'pool' }.map { |_, data| data.split('/').map(&:to_i) }
      next "#{pools.size} measurements of the pool, not 2" unless pools.size == 2

      first_problem(expect('ending', :complete, result.ending),
                    pools[1][0] <= pools[0][0] + 1 ? nil : "the pool has #{pools.map(&:first).join(', then ')} blocks",
                    pools[1][1] < pools[0][1] + 50 ? nil : "the pool has #{pools.map(&:last).join(', then ')} large allocations",
                    want == got.reject { |name, _| name == 'pool' } ? nil : 'the events differ')
    end
  end
end

def run_cache
  stream = deltas(1..4).join
  whole = pieces_upstream([stream])
  finish = { 2 => [['finish', *LAST]] }
  raises = { 2 => [['raise']] }
  half = lambda do |x|
    x.start
    x.write(stream)
    x.closed_by_nginx?
  end
  # An uri of its own for each test and each run, as the cache stays.
  uri = -> { "/cached/#{next_id}" }
  asks = lambda do |path, ops, status, &answer|
    asked = false
    result = exchange(path, ops: ops) do |x|
      asked = true
      answer.call(x)
    end
    first_problem(expect('X-Cache', status, result.headers['x-cache']),
                  expect('the upstream was asked', status != 'HIT', asked),
                  compare(result, Model.new(stream, ops: ops)))
  end

  test('complete') do
    path = uri.call
    # a hit runs the code again, on the bytes of the upstream
    asks.call(path, { '*' => [['data', 'x']] }, 'MISS', &whole) || hit(path, { 3 => [['delete']] }, stream) ||
      hit(path, finish, stream) || hit(path, raises, stream) || hit(path, {}, stream)
  end
  test('finish') do
    path = uri.call
    asks.call(path, finish, 'MISS', &half) || asks.call(path, {}, 'MISS', &whole) || hit(path, {}, stream)
  end
  test('failure') do
    path = uri.call
    asks.call(path, raises, 'MISS', &half) || asks.call(path, {}, 'MISS', &whole) || hit(path, {}, stream)
  end
  at_once = lambda do |x|
    x.start
    x.sock.write("#{x.frame(stream)}0\r\n\r\n")
  end
  test('finish_after_the_end') do
    # nginx had read the whole response of the upstream
    path = uri.call
    asks.call(path, finish, 'MISS', &at_once) || hit(path, {}, stream)
  end
  test('failure_after_the_end') do
    # The same rule as for #finish: the copy is the whole response of the
    # upstream, and the filter reads it again for each hit.
    path = uri.call
    asks.call(path, raises, 'MISS', &at_once) || hit(path, raises, stream) || hit(path, {}, stream)
  end
  { 'finish' => finish, 'failure' => raises }.each do |key, ops|
    test("#{key}_and_the_upstream_cut") do
      # the end of the connection, before the end of the response
      path = uri.call
      cut = lambda do |x|
        x.cork
        x.start
        x.write(stream)
        x.close
      end
      asks.call(path, ops, 'MISS', &cut) || asks.call(path, {}, 'MISS', &whole) || hit(path, {}, stream)
    end
    test("#{key}_at_the_end_of_the_connection") do
      # a response without a length ends with its connection: nginx has all of it
      path = uri.call
      until_close = lambda do |x|
        x.cork
        x.start(length: :close)
        x.write(stream)
        x.close
      end
      asks.call(path, ops, 'MISS', &until_close) || hit(path, {}, stream)
    end
  end
  test('refused') do
    # proxy_cache_valid has 502
    path = uri.call
    compressed = lambda do |x|
      x.start(headers: { 'Content-Encoding' => 'gzip' })
      x.write(Zlib.gzip(stream))
      x.closed_by_nginx?
    end
    results = Array.new(2) { exchange(path, &compressed) }
    got = results.map { |r| [r.status, r.headers['x-cache']] }
    first_problem(expect('status and X-Cache', [[502, 'MISS']] * 2, got), asks.call(path, {}, 'MISS', &whole))
  end
  # proxy_store is off for a location whose filter may change the stream.
  { 'complete' => [{}, whole], 'finish' => [finish, half], 'failure' => [raises, half] }.each do |key, (ops, answer)|
    test("store_#{key}") do
      name = next_id
      stored = File.join(PREFIX, 'html/event_change_store/stored', name)
      temp = -> { Dir.glob(File.join(PREFIX, 'proxy_temp/**/*')).count { |f| File.file?(f) } }
      before = temp.call
      result = exchange("/stored/#{name}", ops: ops, &answer)
      first_problem(compare(result, Model.new(stream, ops: ops)),
                    expect('the stored copy', false, File.exist?(stored)),
                    expect('the temporary files', before, temp.call))
    end
  end
end

# A request that the cache answers.
def hit(path, ops, stream)
  result = exchange(path, ops: ops)
  first_problem(expect('X-Cache', 'HIT', result.headers['x-cache']), compare(result, Model.new(stream, ops: ops)))
end

def run_others
  stream = deltas(1..3).join
  named = { 'ETag' => '"a"', 'Last-Modified' => 'Mon, 21 Dec 2026 00:00:00 GMT', 'Accept-Ranges' => 'bytes',
            'X-Other' => 'x' }

  # Responses that the filter does not read go on as they came.
  { 'json' => ['200 OK', { type: 'application/json' }, '{"a":1}'],
    'json_error' => ['429 Too Many Requests', { type: 'application/json' }, '{"error":1}'] }.each do |key, values|
    status, options, body = values
    test(key) do
      result = exchange('/change', ops: { '*' => [['delete']] }) do |x|
        x.start(status, length: body.bytesize, headers: named, **options)
        x.write(body)
      end
      first_problem(expect('status', status.to_i, result.status), expect('body', body, result.body),
                    expect('the length', body.bytesize.to_s, result.headers['content-length']),
                    expect('the ETag', '"a"', result.headers['etag']), expect('seen', '', result.log.seen))
    end
  end
  { '204' => '204 No Content', '304' => '304 Not Modified' }.each do |key, status|
    test("status_#{key}") do
      result = exchange('/change') { |x| x.start(status, length: 0) }
      first_problem(expect('status', key.to_i, result.status), expect('body', '', result.body),
                    expect('seen', '', result.log.seen), expect('$mruby_event_end', '', result.log.end))
    end
  end
  test('head') do
    id = next_id
    done = UPSTREAM.plan(id) { |x| x.start(length: stream.bytesize, headers: { 'Content-Encoding' => 'gzip' }) }
    raw = raw_request("HEAD /change HTTP/1.1\r\nHost: localhost\r\nX-Case: #{id}\r\nConnection: close\r\n\r\n")
    upstream_value(done)
    first_problem(expect('status', '200', raw[/\AHTTP\S+ (\d+)/, 1]),
                  expect('the body', '', raw.split("\r\n\r\n", 2)[1]),
                  expect('seen', '', log_line(id).seen))
  end

  # The headers that describe the stream of the upstream.
  test('headers') do
    result = exchange('/change') do |x|
      x.start(length: stream.bytesize, headers: named)
      x.write(stream)
    end
    first_problem(compare(result, Model.new(stream)),
                  expect('the headers', [nil, nil, nil, nil, 'x'],
                         %w[content-length etag last-modified accept-ranges x-other].map { |h| result.headers[h] }))
  end
  # nginx cuts no range out of a response that the code may change: the client
  # gets all of it, changed.
  { 'one' => 'bytes=0-9', 'several' => 'bytes=0-1,2-1000', 'last' => 'bytes=-20' }.each do |key, range|
    { 'file' => '/event_change.sse', 'handler' => '/handler', 'forced' => '/forced' }.each do |from, path|
      test("range_#{key}_#{from}") do
        file = File.binread(File.join(PREFIX, 'html/event_change.sse'))
        ops = { '*' => [['data', 'x' * 50]] }
        answer = answer_with(file, length: file.bytesize, headers: { 'Accept-Ranges' => 'bytes' }) if from == 'forced'
        result = exchange(path, ops: ops, headers: { 'Range' => range, 'X-Stream' => hex(file) }, &answer)
        first_problem(compare(result, Model.new(file, ops: ops)),
                      expect('the ranges', nil, result.headers['accept-ranges']))
      end
    end
  end
  test('gzip') do
    ops = { 2 => [['data', 'x']], 3 => [['finish', *LAST]] }
    result = exchange('/gzip', ops: ops, headers: { 'Accept-Encoding' => 'gzip' }) do |x|
      x.start
      x.write(stream)
      x.closed_by_nginx?
    end
    first_problem(expect('the encoding', 'gzip', result.headers['content-encoding']),
                  expect('ending', :complete, result.ending),
                  expect('body', Model.new(stream, ops: ops).body, Zlib.gunzip(result.body)))
  end

  # A part of a page and a subrequest: #finish ends the part, not the page.
  { 'finish' => [{ 2 => [['finish', *LAST]] }, :complete], 'data' => [{ '*' => [['data', 'x']] }, :complete],
    'raise' => [{ 2 => [['raise']] }, :cut] }.each do |key, (ops, ending)|
    answer = lambda do |x|
      x.start
      x.write(stream)
      key == 'data' ? x.finish : x.closed_by_nginx?
    end
    body = Model.new(stream, ops: ops).body
    test("ssi_#{key}") do
      result = exchange('/page.shtml', ops: ops, &answer)
      first_problem(expect('ending', ending, result.ending),
                    expect('body', "before|#{body}#{'|after' if ending == :complete}".b, result.body))
    end
    next if key == 'raise'

    test("sub_request_#{key}") do
      result = exchange('/sub_request', ops: ops, &answer)
      first_problem(expect('ending', :complete, result.ending), expect('body', "200|#{body}".b, result.body))
    end
  end

  # The filter of a server.
  host = { 'Host' => 'inherit.example.com' }
  ops = { 1 => [['data', 'x']], 2 => [['raise']] }
  test('inherited') do
    check(["event: update\ndata: a\n\ndata: b\n\ndata: c\n\n"], path: '/', ops: ops, headers: host,
                                                                 listed: ['message'], pass: true)
  end
  test('inherited_not') do
    result = exchange('/reads', ops: ops, headers: host, &pieces_upstream(["data: a\n\n"]))
    first_problem(expect('body', "data: a\n\n", result.body), expect('seen', '', result.log.seen))
  end
end

# The upstream closes its connection after four events, or sends nothing more
# until proxy_read_timeout: the client gets the four events, and then sees that
# the response is not complete. curl exits with 18 for a cut response of HTTP/1.1
# and with 92 for a stream of HTTP/2 that was reset.
def run_cut
  stream = deltas(1..4).join
  { '1.1' => 18, '2' => 92 }.each do |version, status|
    { 'buffered' => '/cut', 'unbuffered' => '/cut_unbuffered' }.each do |key, path|
      %w[closes stops].each do |how|
        test("http#{version}_#{key}_#{how}") do
          id = next_id
          done = UPSTREAM.plan(id) do |x|
            x.start
            deltas(1..4).each { |event| x.write(event) }
            # nginx passes the events on before it sees the end
            sleep 0.5
            how == 'closes' ? x.close : x.closed_by_nginx?
          end
          body, curl = Open3.capture2('curl', '-s', '-k', version == '2' ? '--http2' : '--http1.1', '--max-time',
                                      LIMIT.to_s, '--resolve', "localhost:#{TLS_PORT}:127.0.0.1", '-H', "X-Case: #{id}",
                                      '-H', "X-Ops: #{ops_header({})}", "https://localhost:#{TLS_PORT}#{path}")
          upstream_value(done)
          first_problem(expect('body', stream.b, body.b), expect('the exit status of curl', status, curl.exitstatus))
        end
      end
    end
  end
end

def run_http23
  stream = deltas(1..4).join
  HttpVersions::VERSIONS.each do |version|
    request = lambda do |ops, &answer|
      id = next_id
      done = UPSTREAM.plan(id, &answer)
      begin
        res = HttpVersions.request(version, TLS_PORT, '/change',
                                   headers: { 'X-Case' => id, 'X-Ops' => ops_header(ops) })
      rescue StandardError => e
        res = e
      end
      [res, log_line(id), upstream_value(done)]
    end
    half = lambda do |x|
      x.start
      x.write(stream)
      x.closed_by_nginx?
    end
    { 'changed' => [{ 1 => [['data', 'x']], 2 => [['delete']], 3 => [['insert', ['n', 'y']]] },
                    pieces_upstream(deltas(1..4))],
      'finish' => [{ 2 => [['finish', *LAST]] }, half] }.each do |key, (ops, answer)|
      test("http#{version}_#{key}") do
        res, log, closed = request.call(ops, &answer)
        next res.message if res.is_a?(Exception)

        first_problem(expect('version', version, res.version), expect('status', 200, res.code),
                      expect('body', Model.new(stream, ops: ops).body, res.body),
                      expect('$mruby_event_end', key == 'finish' ? 'finish' : '', log.end),
                      key == 'finish' ? expect('the upstream saw its connection closed', true, closed) : nil)
      end
    end
    # A failure in mid-stream: the client sees that the response is not
    # complete. The connection of HTTP/1.1 is closed, the stream of HTTP/2 or
    # HTTP/3 is reset.
    message = { '1.1' => /curl: \((?:18|52|56)\)/, '2' => /curl: \(92\)/, '3' => /reset/ }[version]
    # The output of a handler that a filter cannot check: the client gets 502,
    # before the header of the response, over every version.
    test("http#{version}_refused_handler") do
      id = next_id
      begin
        res = HttpVersions.request(version, TLS_PORT, '/handler',
                                   headers: { 'X-Case' => id, 'X-Stream' => hex(stream), 'X-Encoding' => 'br' })
      rescue StandardError => e
        res = e
      end
      got = if res.is_a?(Exception)
              "the client got #{res.message}"
            else
              first_problem(expect('status', 502, res.code),
                            res.body.include?('<title>502 Bad Gateway</title>') ? nil : "body #{res.body.inspect}")
            end
      first_problem(got, expect('$mruby_event_end', 'error', log_line(id).end))
    end
    # A failure: the client sees that the response is not complete.
    test("http#{version}_error") do
      res, log, closed = request.call({ 3 => [['raise']] }, &half)
      first_problem(res.is_a?(Exception) && message.match?(res.message) ? nil : "the client got #{res.inspect}",
                    expect('$mruby_event_end', 'error', log.end),
                    expect('the upstream saw its connection closed', true, closed))
    end
  end
  # Over HTTP/2, the events before the failure arrive before the reset.
  test('http2_error_events') do
    id = next_id
    ops = { 3 => [['raise']] }
    done = UPSTREAM.plan(id) do |x|
      x.start
      x.write(stream)
      x.closed_by_nginx?
    end
    body, = Open3.capture2e('curl', '-s', '-k', '--http2', '--max-time', LIMIT.to_s, '--resolve',
                            "localhost:#{TLS_PORT}:127.0.0.1", '-H', "X-Case: #{id}", '-H',
                            "X-Ops: #{ops_header(ops)}", "https://localhost:#{TLS_PORT}/change")
    upstream_value(done)
    expect('body', Model.new(stream, ops: ops).body, body.b)
  end
end

begin
  modes = %w[splits fuzz methods finish errors slow memory cache others cut http23]
  raise "no mode #{ARGV[0].inspect}" unless modes.include?(ARGV[0])

  send("run_#{ARGV[0]}")
rescue StandardError => e
  out('error', "#{e.class}: #{e.message} (#{e.backtrace.first})")
  exit 1
ensure
  UPSTREAM.stop
end

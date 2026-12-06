#!/usr/bin/env ruby
# frozen_string_literal: true

# Client and raw SSE upstream for test/t/cases/event_filter.rb (CRuby). It
# starts an upstream on 127.0.0.1:18213 (the upstream event_filter_sse of
# test/conf/conf.d/99-event-filter.conf) in this process, sends the
# requests of one mode to nginx on 18208 and 18209, stops the upstream,
# and prints one "key=value" line per observation; "ok" when what nginx did
# matched what the client expected, or what differed.
#
# Usage: ruby test/t/cases/_event_filter_client.rb MODE
#
#   apis    Messages and Responses streams of test/soak/mock_llm.rb, with the
#           usage that the filter's code read; a Responses terminal event
#           larger than max_size
#   splits  streams with every kind of line end, a byte order mark,
#           comments and other fields, split into two pieces at every byte
#           and into pieces of one byte
#   fuzz    random streams split at random places (EVENT_FILTER_FUZZ
#           streams, 300 by default, from the seed EVENT_FILTER_SEED)
#   cases   the variables, max_size, an exception in the code, an event
#           named after an uncopied data line, the calls that the code may
#           make, #json, the server level and a fallback
#   abort   a client that closes the connection in the middle of a stream,
#           and an upstream that closes or resets it
#
# The request body tells the upstream what to answer, as JSON: "pieces"
# (each piece in hex, written as one HTTP chunk and with one write), and
# optionally "delay_ms" (a sleep before each piece after the first),
# "end" ("complete"; "close" to close the connection after the pieces
# without the last chunk; "reset" to reset it half a second after them) and "type" (the Content-Type, text/event-stream
# by default). With the request header X-Status, the upstream answers that
# status with a short body instead. Each request has the request header
# X-Case, which the access log logs/event_filter.log of nginx gives first on
# the line of the request; the client reads that line for what the filter's
# code saw and the variables.
#
# Every exchange has a limit of LIMIT seconds, long enough for nginx under
# valgrind. When a step fails, the script prints error=<message> and exits
# with 1; the lines printed before stay.

require 'json'
require 'socket'
require_relative '../../soak/mock_llm'
require_relative '../../soak/http_client'

LIMIT = 60
PORT = 18208
SERVER_PORT = 18209
UPSTREAM_PORT = 18213
LOG = File.join(ENV.fetch('NGINX_INSTALL_DIR', File.expand_path('../../../build/nginx', __dir__)),
                'logs/event_filter.log')
ERROR_LOG = File.join(File.dirname(LOG), 'error.log')
BOM = "\xEF\xBB\xBF".b

# The lines of error.log that contain text.
def error_lines(text)
  File.foreach(ERROR_LOG, mode: 'rb').count { |l| l.include?(text) }
end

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

# The raw SSE upstream: one thread per connection.
class Upstream
  def initialize(port)
    @server = TCPServer.new('127.0.0.1', port)
    @thread = Thread.new { accept_loop }
  end

  def stop
    @server.close
    @thread.join(5)
  end

  private

  def accept_loop
    loop do
      sock = @server.accept
      Thread.new(sock) { |s| serve(s) }
    end
  rescue IOError, SystemCallError
    nil
  end

  def serve(sock)
    head = +''
    head << sock.readpartial(65_536) until head.include?("\r\n\r\n")
    head, body = head.split("\r\n\r\n", 2)
    headers = head.split("\r\n").drop(1).to_h { |l| l.split(': ', 2).then { |k, v| [k.downcase, v] } }
    length = headers['content-length'].to_i
    body << sock.readpartial(65_536) while body.bytesize < length
    if headers['x-status'].to_s != ''
      text = "status #{headers['x-status']}\n"
      sock.write("HTTP/1.1 #{headers['x-status']} Error\r\nContent-Type: text/plain\r\n" \
                 "Content-Length: #{text.bytesize}\r\nConnection: close\r\n\r\n#{text}")
      return
    end
    answer(sock, JSON.parse(body))
  rescue IOError, SystemCallError
    nil
  ensure
    sock.close unless sock.closed?
  end

  def answer(sock, spec)
    sock.write("HTTP/1.1 200 OK\r\nContent-Type: #{spec['type'] || 'text/event-stream'}\r\n" \
               "Transfer-Encoding: chunked\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n")
    spec['pieces'].each_with_index do |piece, i|
      data = [piece].pack('H*')
      next if data.empty?

      sleep(spec['delay_ms'] / 1000.0) if i.positive? && spec['delay_ms'].to_i.positive?
      sock.write("#{data.bytesize.to_s(16)}\r\n#{data}\r\n")
    end
    case spec['end']
    when 'reset'
      # a reset discards what the other side has not read yet: wait first
      sleep 0.5
      sock.setsockopt(Socket::SOL_SOCKET, Socket::SO_LINGER, [1, 0].pack('ii'))
    when 'close'
      nil
    else
      sock.write("0\r\n\r\n")
    end
  end
end

# The events of a stream by the rules of the HTML Standard ("Interpreting an
# event stream"), with what the filter gives for listed (the listed names)
# and max_size: [given, count, last, oversize]. given lists [name, data] of
# the events that the code runs for, count the dispatched events, last the
# name of the last one (256 bytes at most) or "", oversize the name of the
# last listed event larger than max_size or "". The data of an event is
# kept only while its name can still be a listed one, as the filter does
# (docs/proposals/archive/sse-event-filter.md, section 4).
def reference(stream, listed, max_size)
  s = stream.b
  s = s.byteslice(3..) if s.start_with?(BOM)
  is_listed = ->(name) { name.bytesize <= 256 && listed.include?(name) }
  given = []
  count = 0
  last = +''
  oversize = +''
  ev = nil
  reset = lambda do
    ev = { name: nil, listed: false, has_data: false, complete: true, oversize: false, data: +''.b }
  end
  reset.call
  pos = 0
  while (m = /\r\n|\r|\n/n.match(s, pos))
    line = s.byteslice(pos...m.begin(0))
    pos = m.end(0)
    if line.empty?
      if ev[:has_data]
        name = ev[:name].to_s.empty? ? 'message' : ev[:name]
        listed_now = ev[:name].nil? ? is_listed.call('message') : ev[:listed]
        count += 1
        last = name.byteslice(0, 256)
        if listed_now
          if ev[:oversize]
            oversize = name
          elsif ev[:complete]
            given << [name, ev[:data].byteslice(0...-1)]
          end
        end
      end
      reset.call
      next
    end
    next if line.start_with?(':')

    field, value = line.include?(':') ? line.split(':', 2) : [line, +'']
    value = value.byteslice(1..) if value.start_with?(' ')
    case field
    when 'event'
      ev[:name] = value
      ev[:listed] = value.empty? ? is_listed.call('message') : is_listed.call(value)
    when 'data'
      ev[:has_data] = true
      copying = !ev[:oversize] && (ev[:name].nil? || ev[:listed])
      ev[:complete] = false if !copying && !ev[:oversize]
      if copying
        if ev[:data].bytesize + value.bytesize > max_size
          ev[:oversize] = true
        else
          ev[:data] << value << "\n"
        end
      end
    end
  end
  [given, count, last, oversize]
end

# A value that escape=json of nginx wrote: it escapes '"', '\\' and the bytes
# below 0x20, and writes the other bytes as they are.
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

# The line of the access log for the case id, as
# [count, last, first_time, oversize, seen], waiting up to LIMIT seconds.
def log_line(id)
  deadline = now + LIMIT
  loop do
    # nginx writes a line with one write(), which a read at the same time
    # can see in part: only a line with its newline is complete.
    line = File.exist?(LOG) && File.foreach(LOG, mode: 'rb').find { |l| l.start_with?("#{id}\t") && l.end_with?("\n") }
    if line
      fields = line.chomp.split("\t", -1).map { |f| unescape_json(f) }
      return fields.drop(1)
    end
    raise "no access log line for #{id} within #{LIMIT} s" if now > deadline

    sleep 0.05
  end
end

# The events in $event_filter_seen of /filter and /tiny: [name, data] pairs.
def seen_events(seen)
  seen.split(';').map { |e| e.split(':', 2).map { |h| [h].pack('H*') } }
end

$case = 0
$stats = Hash.new(0)

# POSTs the spec of the stream to path; returns [status, headers, body,
# ending, log fields]. With stop, reads until it returns true for the body
# so far, then closes the connection.
def exchange(path, pieces, port: PORT, headers: {}, delay_ms: 0, finish: 'complete', type: nil, stop: nil)
  $case += 1
  id = "#{ARGV[0]}-#{Process.pid}-#{$case}"
  spec = { pieces: pieces.map { |p| hex(p) }, delay_ms: delay_ms, end: finish }
  spec[:type] = type if type
  client = Client.new(port, io_timeout: LIMIT)
  status, response_headers, body, ending =
    client.stream('POST', path, { 'X-Case' => id, 'Content-Type' => 'application/json' }.merge(headers),
                  JSON.generate(spec)) { |b| stop ? stop.call(b) : false }
  client.close
  [status, response_headers, body, ending, log_line(id)]
end

# Checks one stream through /filter (or path) against the reference;
# returns nil or what differed.
def check_stream(pieces, path: '/filter', listed: %w[message update], max_size: 1024 * 1024)
  stream = pieces.join.b
  status, _, body, ending, (count, last, _, oversize, seen) = exchange(path, pieces)
  given, rcount, rlast, roversize = reference(stream, listed, max_size)
  $stats[:events] += rcount
  $stats[:given] += given.size
  $stats[:oversize] += 1 unless roversize.empty?
  problems = []
  problems << "status #{status}" unless status == 200
  problems << "ending #{ending}" unless ending == :complete
  problems << 'the body differs' unless body.b == stream
  problems << "count #{count} != #{rcount}" unless count.to_i == rcount
  problems << "last #{last.inspect} != #{rlast.inspect}" unless last.b == rlast.b
  problems << "oversize #{oversize.inspect} != #{roversize.inspect}" unless oversize.b == roversize.b
  got = seen_events(seen)
  problems << "seen #{got.inspect} != #{given.inspect}" unless got == given
  problems.empty? ? nil : "#{problems.join(', ')} for #{stream.inspect} in #{pieces.map(&:bytesize).inspect}"
end

def report(key, failures, total)
  out(key, failures.empty? ? 'ok' : "#{failures.size} of #{total} failed, first: #{failures.first}")
end

def mock_events(api, **options)
  body = MockLLM.request_body(300, stream: true, api: api)
  [body, MockLLM.stream_events(body, api: api, **options)]
end

def run_apis
  # Messages: the usage of message_start and message_delta, through the
  # filter in one write per event, in one write, and in pieces of 7 bytes.
  body, events = mock_events(:messages)
  start = JSON.parse(events[0][/^data: (.*)$/, 1])['message']['usage']
  delta = JSON.parse(events[-2][/^data: (.*)$/, 1])['usage']
  expected = "1:message_start=#{JSON.generate(start)};2:message_delta=#{JSON.generate(delta)};"
  stream = events.join
  { 'events' => events, 'one_write' => [stream], 'pieces_7' => stream.b.scan(/.{1,7}/mn) }.each do |how, pieces|
    status, _, got, ending, (count, last, first, oversize, seen) = exchange('/messages', pieces)
    out("messages_#{how}", status == 200 && ending == :complete && got.b == stream.b ? 'ok' : "#{status} #{ending}")
    out("messages_#{how}_seen", seen == expected ? 'ok' : seen)
    out("messages_#{how}_vars", "#{count}|#{last}|#{oversize}")
    out("messages_#{how}_first_time", first.match?(/\A\d+\.\d{3}\z/) ? 'ok' : first.inspect)
  end
  _, _, got, = exchange('/plain', events)
  out('messages_plain', got.b == stream.b ? 'ok' : 'the body differs')

  # Responses: the usage of response.created (null) and of the terminal
  # event, for each terminal event.
  MockLLM::TERMINALS.each do |terminal|
    _, events = mock_events(:responses, terminal: terminal)
    terminal_event = events.last[/^event: (.*)$/, 1]
    usage = JSON.parse(events.last[/^data: (.*)$/, 1])['response']['usage']
    expected = "1:response.created=null;2:#{terminal_event}=#{JSON.generate(usage)};"
    status, _, got, ending, (count, last, _, oversize, seen) = exchange('/responses', events)
    out("responses_#{terminal}",
        status == 200 && ending == :complete && got.b == events.join.b ? 'ok' : "#{status} #{ending}")
    out("responses_#{terminal}_seen", seen == expected ? 'ok' : seen)
    out("responses_#{terminal}_vars", "#{count}|#{last}|#{oversize}")
  end

  # A terminal event larger than max_size=1k: it reaches the client
  # unchanged, the code does not run for it, and the log names it.
  _, events = mock_events(:responses)
  info = 'the data of the event "response.completed" is larger than max_size 1024; it is not given to Ruby'
  before = error_lines(info)
  status, _, got, ending, (count, last, _, oversize, seen) = exchange('/responses_small', events)
  out('responses_small_info', error_lines(info) - before)
  out('responses_small', status == 200 && ending == :complete && got.b == events.join.b ? 'ok' : "#{status} #{ending}")
  out('responses_small_seen', seen)
  out('responses_small_vars', "#{count}|#{last}|#{oversize}")
end

# Streams that exercise the rules of the framing.
SPLIT_STREAMS = [
  "data: one\n\n",
  "data: a\r\ndata: b\r\n\r\nevent: update\rdata:c\r\r",
  "#{BOM}event: update\ndata: x\n\n",
  "\xEF\xBB\xBF\xEF\xBB\xBFdata: twice\n\n".b,
  "\xEF\xBBdata: no\n\ndata: yes\n\n".b,
  ": comment\nid: 7\nretry: 100\nfoo: bar\ndata\ndata:\ndata:  two spaces\n\n",
  "event\ndata: empty event field\n\nevent:\ndata: empty value\n\n",
  "event: other\ndata: skip\n\nevent: update\ndata: {\"a\":1}\ndata: {\"b\":2}\n\n",
  "data: before name\nevent: update\n\ndata: before other\nevent: other\n\n",
  "event: other\ndata: not kept\nevent: update\n\n",
  "dat: x\ndatax: y\neventx: update\ndata: z\n\n",
  "data: \xE3\x81\x82\xE3\x81\x84\r\n\r\ndata: no end",
  "event: update\ndata: one\nevent: message\ndata: two\n\n\n\n:\n"
].map(&:b).freeze

def run_splits
  failures = []
  total = 0
  SPLIT_STREAMS.each do |stream|
    (0..stream.bytesize).each do |i|
      total += 1
      problem = check_stream([stream.byteslice(0, i), stream.byteslice(i..)])
      failures << problem if problem
    end
    total += 1
    problem = check_stream(stream.chars.map(&:b))
    failures << problem if problem
  end
  report('splits', failures, total)
end

FUZZ_NAMES = ['message', 'update', 'other', '', 'updat', 'update ', 'Update', 'm' * 300].freeze
FUZZ_FIELDS = %w[event data data data id retry foo dat datax eventx].freeze
FUZZ_ENDS = ["\n", "\r", "\r\n"].freeze
FUZZ_VALUES = ['', ' ', 'x', 'hello world', ':', ' : ', '{"a":[1,2]}', "\xE3\x81\x82", "\xFF\x00", 'é' * 40].map(&:b).freeze

def fuzz_line(rng)
  line = case rng.rand(12)
         when 0 then ":#{FUZZ_VALUES.sample(random: rng)}"
         when 1, 2 then "event#{[':', ': ', ':  '].sample(random: rng)}#{FUZZ_NAMES.sample(random: rng)}"
         when 3 then FUZZ_FIELDS.sample(random: rng)
         when 4 then "#{FUZZ_FIELDS.sample(random: rng)}: #{FUZZ_VALUES.sample(random: rng)}"
         else "data#{[':', ': ', ':  '].sample(random: rng)}#{FUZZ_VALUES.sample(random: rng) * rng.rand(1..3)}"
         end
  line.b + FUZZ_ENDS.sample(random: rng)
end

# A stream of 1 to 8 events of 1 to 5 random lines each, most of them
# ended by an empty line.
def fuzz_stream(rng)
  s = +''.b
  s << BOM if rng.rand(6).zero?
  s << "\xEF\xBB".b if rng.rand(20).zero?
  rng.rand(1..8).times do
    rng.rand(1..5).times { s << fuzz_line(rng) }
    s << FUZZ_ENDS.sample(random: rng) unless rng.rand(8).zero?
  end
  s
end

def fuzz_pieces(stream, rng)
  cuts = Array.new(rng.rand(0..6)) { rng.rand(0..stream.bytesize) }.sort.uniq
  ([0] + cuts + [stream.bytesize]).each_cons(2).map { |a, b| stream.byteslice(a...b) }
end

def run_fuzz
  seed = Integer(ENV.fetch('EVENT_FILTER_SEED', '20261206'))
  n = Integer(ENV.fetch('EVENT_FILTER_FUZZ', '300'))
  rng = Random.new(seed)
  failures = []
  n.times do
    stream = fuzz_stream(rng)
    pieces = fuzz_pieces(stream, rng)
    problem = check_stream(pieces)
    failures << problem if problem
    # the same stream with a limit of 4 bytes and only "message" listed
    problem = check_stream(pieces, path: '/tiny', listed: %w[message], max_size: 4)
    failures << "tiny: #{problem}" if problem
  end
  report("fuzz_#{seed}", failures, n * 2)
  out('fuzz_stats', "events=#{$stats[:events]} given=#{$stats[:given]} oversize=#{$stats[:oversize]}")
end

def run_cases
  # The variables: count of all events, the last name, no oversize; and an
  # event name longer than 256 bytes cut in $mruby_event_last.
  _, _, _, _, (count, last, first, oversize, seen) =
    exchange('/filter', ["event: other\ndata: 1\n\ndata: 2\n\nevent: update\ndata: 3\n\nevent: x\n\n"])
  out('vars', "#{count}|#{last}|#{oversize}|#{seen_events(seen).map(&:first).join(',')}")
  out('vars_first_time', first.match?(/\A\d+\.\d{3}\z/) ? 'ok' : first.inspect)
  long = 'n' * 300
  _, _, _, _, (count, last,) = exchange('/filter', ["event: #{long}\ndata: 1\n\n"])
  out('long_name', "#{count}|#{last.bytesize}|#{last == long[0, 256]}")
  # a stream without events, and a response that is not a stream
  _, _, _, _, (count, last, first, oversize,) = exchange('/filter', [": nothing\n\n"])
  out('no_events', "#{count}|#{last}|#{first}|#{oversize}")
  _, _, body, _, (count, last, first, oversize, seen) =
    exchange('/filter', ["data: 1\n\n"], type: 'application/json')
  out('not_a_stream', "#{body}|#{count}|#{last}|#{first}|#{oversize}|#{seen}")
  # the media type without case and with parameters
  _, _, _, _, (count,) = exchange('/filter', ["data: 1\n\n"], type: 'Text/Event-Stream; charset=utf-8')
  out('type_parameters', count)

  # max_size=4: data of 4 bytes is given, 5 bytes or "ab\ncd" (5) is not
  _, _, body, _, (count, last, _, oversize, seen) =
    exchange('/tiny', ["data: abcd\n\ndata: abcde\n\ndata: ab\ndata: cd\n\ndata: a\ndata: b\n\n"])
  out('tiny_body', body == "data: abcd\n\ndata: abcde\n\ndata: ab\ndata: cd\n\ndata: a\ndata: b\n\n" ? 'ok' : body)
  out('tiny', "#{count}|#{oversize}|#{seen_events(seen).map(&:last).join(',').gsub("\n", '/')}")

  # A listed name after a data line of an unlisted one: not given, and an
  # info line says so.
  info = 'the event "update" got its name after a data line of another name; it is not given to Ruby'
  before = error_lines(info)
  _, _, _, _, (count, last, _, _, seen) = exchange('/filter', ["event: other\ndata: x\nevent: update\n\n"])
  out('renamed', "#{count}|#{last}|#{seen}|#{error_lines(info) - before}")

  # An exception in the code: the stream goes on, the code runs again.
  stream = "data: 1\n\ndata: 2\n\ndata: 3\n\n"
  raised = 'event filter test raise'
  before = error_lines(raised)
  status, _, body, ending, (count, _, _, _, seen) = exchange('/raise', [stream])
  out('raise', "#{status}|#{ending}|#{body == stream}|#{count}|#{seen_events(seen).map(&:last).join(',')}|" \
               "#{error_lines(raised) - before}")

  # What the code may call.
  _, _, _, _, (_, _, _, _, seen) = exchange('/calls', ["data: 1\n\n"])
  out('calls', seen)

  # #json: paths, values and errors
  data = '{"usage":{"input_tokens":5,"output_tokens":7},"list":[1,"two",null,true,1.5],"t":"\u00e9",' \
         '"big":123456789012345678901234567890}'
  paths = [%w[usage output_tokens], %w[usage], ['list', 1], ['list', 2], ['list', 3], ['list', 4], ['t'],
           ['missing'], ['list', 9], [], ['big'], ['usage.input_tokens']]
  _, _, _, _, (_, _, _, _, seen) = exchange('/json', ["data: #{data}\n\n"],
                                            headers: { 'X-Json-Path' => JSON.generate(paths) })
  out('json', seen)
  _, _, _, _, (_, _, _, _, seen) =
    exchange('/json', ["data: {\"a\":1,\ndata: \"a\":2}\n\ndata: [1,\n\ndata: x\n\n"],
             headers: { 'X-Json-Path' => JSON.generate([['a']]) })
  out('json_errors', seen)

  # A long stream: 2000 listed "tick" events read with #json and 10 "big"
  # events of 70,000 bytes each, then "end"; the request pool does not grow
  # after the 100th listed event.
  pieces = Array.new(20) do |i|
    Array.new(100) { |j| "event: tick\ndata: {\"usage\":{\"output_tokens\":#{i * 100 + j}}}\n\n" }.join +
      (i >= 10 ? "event: big\ndata: #{'b' * 70_000}\n\n" : '')
  end
  pieces << "event: end\ndata: end\n\n"
  _, _, body, _, (count, _, _, _, seen) = exchange('/pool', pieces)
  n, sum, big, at100, at_end = seen.split('|')
  out('pool', "#{body == pieces.join}|#{count}|#{n}|#{sum == (0...2000).sum.to_s}|#{big}|" \
              "#{at100 == at_end ? 'same' : "#{at100} -> #{at_end}"}")

  # The server level, a fallback in a named location, and a location with a
  # filter of its own.
  stream = "data: 1\n\nevent: update\ndata: 2\n\n"
  _, _, _, _, (count, _, _, _, seen) = exchange('/inherit', [stream], port: SERVER_PORT)
  out('inherit', "#{count}|#{seen}")
  status, _, body, _, (count, _, _, _, seen) =
    exchange('/fallback', [stream], port: SERVER_PORT, headers: { 'X-Status' => '503' })
  out('fallback', "#{status}|#{body == stream}|#{count}|#{seen}")
  _, _, _, _, (count, _, _, _, seen) = exchange('/own', [stream], port: SERVER_PORT)
  out('own', "#{count}|#{seen}")
end

def run_abort
  # The client closes the connection after the third event of a stream of
  # 20, one event each 100 ms.
  events = Array.new(20) { |i| "data: #{i}\n\n" }
  status, _, body, ending, (count, _, _, _, seen) =
    exchange('/filter', events, delay_ms: 100, stop: ->(b) { b.scan("\n\n").size >= 3 })
  data = seen_events(seen).map(&:last)
  prefix = data == Array.new(data.size) { |i| i.to_s }
  out('client_abort', "#{status}|#{ending}|#{body.start_with?(events.first(3).join)}|" \
                      "#{count.to_i >= 3 && count.to_i < 20}|#{data.size == count.to_i}|#{prefix}")
  # The upstream closes or resets the connection after 5 events and half of
  # a sixth.
  pieces = Array.new(5) { |i| "data: #{i}\n\n" } + ['data: hal']
  %w[close reset].each do |finish|
    status, _, body, ending, (count, _, _, _, seen) = exchange('/filter', pieces, finish: finish)
    out("upstream_#{finish}", "#{status}|#{ending}|#{body == pieces.join}|#{count}|" \
                              "#{seen_events(seen).map(&:last).join(',')}")
  end
  # nginx answers the next request
  _, _, body, ending, (count,) = exchange('/filter', ["data: after\n\n"])
  out('after', "#{ending}|#{body.inspect}|#{count}")
end

upstream = Upstream.new(UPSTREAM_PORT)
begin
  case ARGV[0]
  when 'apis' then run_apis
  when 'splits' then run_splits
  when 'fuzz' then run_fuzz
  when 'cases' then run_cases
  when 'abort' then run_abort
  else raise "unknown mode #{ARGV[0].inspect}"
  end
rescue StandardError => e
  out('error', "#{e.class}: #{e.message} #{e.backtrace&.first}")
  exit 1
ensure
  upstream.stop
end

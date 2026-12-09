#!/usr/bin/env ruby
# frozen_string_literal: true

# Client and raw upstream for test/t/cases/body_reader.rb (CRuby). It starts
# an upstream on 127.0.0.1:18232 (the upstream body_reader_raw of
# test/conf/conf.d/102-body-reader.conf) in this process, sends the requests
# to nginx on 18230 and 18231, stops the upstream, and prints one
# "key=value" line per observation: "ok" when what nginx did matched what the
# client expected, or what differed.
#
# Usage: ruby test/t/cases/_body_reader_client.rb
#
# The request body tells the upstream what to answer, as JSON: "pieces"
# (each piece in hex, written with one write), "framing" ("chunked", each
# piece one HTTP chunk; "length", with a Content-Length), "status" (200 by
# default), "headers" (more response headers), "delay_ms" (a sleep before
# each piece after the first) and "end" ("complete"; "close" to close the
# connection after the pieces, without the last chunk or before the length
# is reached). Each request has the request header X-Case, which the access
# log logs/body_reader.log of nginx gives first on the line of the request;
# the client reads that line for what the reader's code saw.
#
# Every exchange has a limit of LIMIT seconds, long enough for nginx under
# valgrind. When a step fails, the script prints error=<message> and exits
# with 1; the lines printed before stay.

require 'io/wait'
require 'json'
require 'socket'
require_relative '../../soak/http_client'

LIMIT = 60
PORT = 18230
SERVER_PORT = 18231
UPSTREAM_PORT = 18232
LOGS = File.join(ENV.fetch('NGINX_INSTALL_DIR', File.expand_path('../../../build/nginx', __dir__)), 'logs')
LOG = File.join(LOGS, 'body_reader.log')
ERROR_LOG = File.join(LOGS, 'error.log')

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

def error_lines(text)
  File.foreach(ERROR_LOG, mode: 'rb').count { |l| l.include?(text) }
end

# The raw upstream: one thread per connection.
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
    answer(sock, JSON.parse(body))
  rescue IOError, SystemCallError
    nil
  ensure
    sock.close unless sock.closed?
  end

  def answer(sock, spec)
    pieces = spec['pieces'].map { |p| [p].pack('H*') }
    total = pieces.sum(&:bytesize)
    chunked = spec['framing'] == 'chunked'
    head = +"HTTP/1.1 #{spec['status'] || 200} Answer\r\nContent-Type: application/json\r\n"
    (spec['headers'] || {}).each { |k, v| head << "#{k}: #{v}\r\n" }
    head << (chunked ? "Transfer-Encoding: chunked\r\n" : "Content-Length: #{spec['length'] || total}\r\n")
    head << "Connection: close\r\n\r\n"
    sock.write(head)
    pieces.each_with_index do |data, i|
      next if data.empty?

      sleep(spec['delay_ms'] / 1000.0) if i.positive? && spec['delay_ms'].to_i.positive?
      sock.write(chunked ? "#{data.bytesize.to_s(16)}\r\n#{data}\r\n" : data)
    end
    sock.write("0\r\n\r\n") if chunked && spec['end'] != 'close'
  end
end

# A value that escape=json of nginx wrote.
def unescape_json(field)
  field.b.gsub(/\\(u[0-9a-fA-F]{4}|.)/n) do
    esc = Regexp.last_match(1)
    case esc
    when 'n' then "\n"
    when 'r' then "\r"
    when 't' then "\t"
    else esc.start_with?('u') ? [esc[1..].to_i(16)].pack('C') : esc
    end
  end
end

# The value of $body_reader_seen on the access log line for the case id,
# waiting up to LIMIT seconds.
def log_seen(id)
  deadline = now + LIMIT
  loop do
    line = File.exist?(LOG) && File.foreach(LOG, mode: 'rb').find { |l| l.start_with?("#{id}\t") && l.end_with?("\n") }
    return unescape_json(line.chomp.split("\t", 2)[1].to_s) if line
    raise "no access log line for #{id} within #{LIMIT} s" if now > deadline

    sleep 0.05
  end
end

$case = 0

def case_id
  $case += 1
  "body-reader-#{Process.pid}-#{$case}"
end

# POSTs the spec to path; returns [status, headers, body, ending, seen].
def exchange(path, pieces, framing: 'chunked', status: nil, headers: {}, request_headers: {}, delay_ms: 0,
             finish: 'complete', length: nil)
  id = case_id
  spec = { pieces: pieces.map { |p| hex(p) }, framing: framing, delay_ms: delay_ms, end: finish }
  spec[:status] = status if status
  spec[:headers] = headers unless headers.empty?
  spec[:length] = length if length
  client = Client.new(PORT, io_timeout: LIMIT)
  rstatus, rheaders, body, ending =
    client.stream('POST', path, { 'X-Case' => id, 'Content-Type' => 'application/json' }.merge(request_headers),
                  JSON.generate(spec)) { false }
  client.close
  [rstatus, rheaders, body, ending, log_seen(id)]
end

# GET path on port; returns [status, headers, body, seen].
def get(path, port: PORT, method: 'GET', request_headers: {})
  id = case_id
  client = Client.new(port, io_timeout: LIMIT)
  status, headers, body = client.request(method, path, { 'X-Case' => id }.merge(request_headers), nil, close: true)
  client.close
  [status, headers, body, log_seen(id)]
end

def check(key)
  problems = []
  yield problems
  out(key, problems.empty? ? 'ok' : problems.join(', '))
end

def expect(problems, what, got, want)
  problems << "#{what} #{got.inspect} != #{want.inspect}" unless got == want
end

# The response of path for pieces compared with that of /plain: the client
# gets the same status, framing and bytes, and the code saw them all.
def compare_with_plain(key, path, pieces, framing:, **options)
  whole = pieces.join.b
  pstatus, pheaders, pbody, = exchange('/plain', pieces, framing: framing, **options)
  status, headers, body, ending, seen = exchange(path, pieces, framing: framing, **options)
  check(key) do |p|
    expect(p, 'status', status, pstatus)
    expect(p, 'ending', ending, :complete)
    expect(p, 'body', body.b, whole)
    expect(p, 'plain body', pbody.b, whole)
    expect(p, 'content-length', headers['content-length'], pheaders['content-length'])
    expect(p, 'transfer-encoding', headers['transfer-encoding'], pheaders['transfer-encoding'])
    expect(p, 'seen', seen, "#{whole.bytesize}|false||#{hex(whole)}|200")
  end
end

def run
  json = JSON.generate({ jsonrpc: '2.0', id: 1,
                         result: { tools: [{ name: 'search', description: 'Find' },
                                           { name: 'fetch', description: 'Get' }] } })
  rng = Random.new(Integer(ENV.fetch('BODY_READER_SEED', '20261209')))
  big = Array.new(200_000) { rng.rand(256) }.pack('C*')

  # The bytes that the client gets do not change, for each framing, buffered
  # by nginx and relayed as they arrive, in one piece and in many.
  %w[chunked length].each do |framing|
    %w[read unbuffered].each do |loc|
      compare_with_plain("#{framing}_#{loc}_one", "/#{loc}", [json], framing: framing)
      compare_with_plain("#{framing}_#{loc}_bytes", "/#{loc}", json.chars, framing: framing)
      pieces = []
      rest = big
      until rest.empty?
        n = 1 + rng.rand(20_000)
        pieces << rest.byteslice(0, n)
        rest = rest.byteslice(n..) || ''
      end
      compare_with_plain("#{framing}_#{loc}_big", "/#{loc}", pieces, framing: framing, delay_ms: 1)
    end
  end

  # max_size=16: 16 bytes are kept whole, 17 and 40 truncated to 16; the
  # client gets every byte.
  { 'small_16' => 16, 'small_17' => 17, 'small_40' => 40 }.each do |key, n|
    data = ('a'..'z').to_a.join.*(2).byteslice(0, n)
    status, _, body, ending, seen = exchange('/small', [data.byteslice(0, 5), data.byteslice(5..)])
    check(key) do |p|
      expect(p, 'status', status, 200)
      expect(p, 'ending', ending, :complete)
      expect(p, 'body', body, data)
      expect(p, 'seen', seen, "#{n}|#{n > 16}||#{hex(data.byteslice(0, 16))}|200")
    end
  end

  # #json: values, a missing path, a truncated body, invalid JSON, an empty
  # body.
  paths = JSON.generate([%w[result tools], ['result', 'tools', 1, 'name'], %w[result missing], ['id']])
  _, _, body, _, seen = exchange('/json', json.scan(/.{1,7}/m), request_headers: { 'X-Json-Path' => paths })
  check('json_values') do |p|
    expect(p, 'body', body, json)
    want = ["Array:#{JSON.generate([[{ name: 'search', description: 'Find' }, { name: 'fetch', description: 'Get' }]])}",
            'String:["fetch"]', 'NilClass:[null]', 'Integer:[1]'].join('|')
    expect(p, 'seen', seen, want)
  end
  long = JSON.generate({ text: 'x' * 2000 })
  _, _, body, _, seen = exchange('/json', [long], request_headers: { 'X-Json-Path' => '[["text"]]' })
  check('json_truncated') do |p|
    expect(p, 'body', body, long)
    expect(p, 'seen', seen, '!RuntimeError:Nginx::Filter::Body#json: the response body is larger than max_size ' \
                            '1024; the body reader kept its first 1024 bytes')
  end
  _, _, _, _, seen = exchange('/json', ['{"a":'], request_headers: { 'X-Json-Path' => '[["a"]]' })
  check('json_invalid') do |p|
    want = '!Nginx::JSONError:the response body is not valid JSON: '
    p << "seen #{seen.inspect}" unless seen.start_with?(want)
  end
  _, _, body, _, seen = exchange('/json', [], framing: 'length', request_headers: { 'X-Json-Path' => '[["a"]]' })
  check('json_empty') do |p|
    expect(p, 'body', body, '')
    expect(p, 'seen', seen, '!Nginx::JSONError:the response body is not valid JSON: no JSON value in the response ' \
                            'body at byte 0')
  end

  # An empty body, chunked and with Content-Length 0: the code runs.
  %w[chunked length].each do |framing|
    status, _, body, _, seen = exchange('/read', [], framing: framing)
    check("empty_#{framing}") do |p|
      expect(p, 'status', status, 200)
      expect(p, 'body', body, '')
      expect(p, 'seen', seen, '0|false|||200')
    end
  end

  # A status that is not 2xx: the code runs with the body.
  status, _, body, _, seen = exchange('/read', ['{"error":"none"}'], status: 404)
  check('status_404') do |p|
    expect(p, 'status', status, 404)
    expect(p, 'body', body, '{"error":"none"}')
    expect(p, 'seen', seen, "16|false||#{hex('{"error":"none"}')}|404")
  end

  # Content-Encoding: the bytes pass unchanged and are not kept; #json
  # raises. identity is read as no encoding.
  gz = "\x1f\x8b\x08\x00compressed?".b
  status, headers, body, _, seen = exchange('/read', [gz], headers: { 'Content-Encoding' => 'gzip' })
  check('encoded') do |p|
    expect(p, 'status', status, 200)
    expect(p, 'content-encoding', headers['content-encoding'], 'gzip')
    expect(p, 'body', body.b, gz)
    expect(p, 'seen', seen, "#{gz.bytesize}|false|gzip|nil|200")
  end
  _, _, _, _, seen = exchange('/json', [gz], headers: { 'Content-Encoding' => 'gzip' },
                                             request_headers: { 'X-Json-Path' => '[["a"]]' })
  check('encoded_json') do |p|
    expect(p, 'seen', seen, '!RuntimeError:Nginx::Filter::Body#json: the response has Content-Encoding gzip, ' \
                            'which the body reader does not decode')
  end
  _, _, _, _, seen = exchange('/read', ['{}'], headers: { 'Content-Encoding' => 'identity' })
  check('identity') { |p| expect(p, 'seen', seen, "2|false||#{hex('{}')}|200") }

  # A 204 and a 304 that nginx relays over HTTP/1.1 have no body: the code
  # does not run, as for a HEAD request.
  [204, 304].each do |code|
    status, _, body, _, seen = exchange('/read', [], framing: 'length', status: code)
    check("status_#{code}") do |p|
      expect(p, 'status', status, code)
      expect(p, 'body', body, '')
      expect(p, 'seen', seen, '')
    end
  end

  # A HEAD request runs no code.
  id = case_id
  sock = Socket.tcp('127.0.0.1', PORT, connect_timeout: 5)
  sock.write("HEAD /body_reader_file.txt HTTP/1.1\r\nHost: localhost\r\nX-Case: #{id}\r\nConnection: close\r\n\r\n")
  raw = +''
  raw << sock.readpartial(65_536) while sock.wait_readable(LIMIT) && !sock.eof?
  sock.close
  status = raw[%r{\AHTTP/1\.1 (\d{3})}, 1].to_i
  seen = log_seen(id)
  check('head') do |p|
    expect(p, 'status', status, 200)
    expect(p, 'seen', seen, '')
  end

  # A static file, which nginx reads from the file.
  file = File.binread(File.join(LOGS, '../html/body_reader_file.txt'))
  status, _, body, seen = get('/body_reader_file.txt')
  check('static_file') do |p|
    expect(p, 'status', status, 200)
    expect(p, 'body', body, file)
    expect(p, 'seen', seen, "#{file.bytesize}|false||#{hex(file)}|200")
  end

  # A Range request to the static file: nginx's range filter, which runs
  # before the reader, answers 206, and the reader keeps the bytes of the
  # range, or the multipart/byteranges body of several ranges.
  status, _, body, seen = get('/body_reader_file.txt', request_headers: { 'Range' => 'bytes=4-13' })
  check('static_file_range') do |p|
    expect(p, 'status', status, 206)
    expect(p, 'body', body, file.byteslice(4, 10))
    expect(p, 'seen', seen, "10|false||#{hex(file.byteslice(4, 10))}|206")
  end
  status, headers, body, seen = get('/body_reader_file.txt', request_headers: { 'Range' => 'bytes=0-3,20-23' })
  check('static_file_ranges') do |p|
    expect(p, 'status', status, 206)
    type = headers['content-type'].to_s
    p << "content-type #{type.inspect}" unless type.start_with?('multipart/byteranges')
    p << "body #{body.inspect}" unless body.include?(file.byteslice(0, 4)) && body.include?(file.byteslice(20, 4))
    expect(p, 'seen', seen, "#{body.bytesize}|false||#{hex(body)}|206")
  end

  # The upstream closes before the end of the body: the code does not run.
  status, _, body, ending, seen = exchange('/unbuffered', %w[abc def], finish: 'close')
  check('upstream_closed') do |p|
    expect(p, 'status', status, 200)
    expect(p, 'body', body, 'abcdef')
    expect(p, 'ending', ending, :cut)
    expect(p, 'seen', seen, '')
  end

  # An exception in the code is logged; the response goes on.
  before = error_lines('body reader test raise')
  status, _, body, _, seen = exchange('/raise', %w[raised body])
  check('raise') do |p|
    expect(p, 'status', status, 200)
    expect(p, 'body', body, 'raisedbody')
    expect(p, 'seen', seen, '10')
    expect(p, 'error.log lines', error_lines('body reader test raise') - before, 1)
  end

  # The calls that the code may make.
  _, _, body, _, seen = exchange('/calls', ['{}'])
  check('calls') do |p|
    expect(p, 'body', body, '{}')
    want = /\Arputs=RuntimeError,header=RuntimeError,async=RuntimeError,body=RuntimeError,event=RuntimeError,
            redirect=RuntimeError,uri=\/calls,header_in=set,store=ok,dict=\d+,log=ok\z/x
    p << "seen #{seen.inspect}" unless seen.match?(want)
  end
  status, headers, body, _, seen = exchange('/with_body_filter', %w[lower case], framing: 'length')
  check('with_body_filter') do |p|
    expect(p, 'status', status, 200)
    expect(p, 'body', body, 'LOWERCASE')
    expect(p, 'x-body-reader', headers['x-body-reader'], nil)
    expect(p, 'seen', seen, 'lowercase|RuntimeError')
  end
  # The reader runs before the mruby body filter sends the response: the
  # body filter, which reads a body with a Content-Length, sees what the
  # reader assigned, buffered by nginx and relayed as it arrives.
  { 'order_buffered' => '/order', 'order_unbuffered' => '/order_unbuffered' }.each do |key, path|
    status, _, body, ending, seen = exchange(path, %w[lower case], framing: 'length')
    check(key) do |p|
      expect(p, 'status', status, 200)
      expect(p, 'ending', ending, :complete)
      expect(p, 'body', body, 'lowercase|reader:9')
      expect(p, 'seen', seen, '9')
    end
  end
  # A 206 that the upstream sends with the length of its part: nginx relays
  # it as it is, and the reader runs at the last byte of that length, before
  # the body filter sends the response, as for a 200.
  { 'order_partial_buffered' => '/order', 'order_partial_unbuffered' => '/order_unbuffered' }.each do |key, path|
    status, headers, body, ending, seen =
      exchange(path, %w[lower case], framing: 'length', status: 206, headers: { 'Content-Range' => 'bytes 0-8/20' })
    check(key) do |p|
      expect(p, 'status', status, 206)
      expect(p, 'content-range', headers['content-range'], 'bytes 0-8/20')
      expect(p, 'ending', ending, :complete)
      expect(p, 'body', body, 'lowercase|reader:9')
      expect(p, 'seen', seen, '9')
    end
  end
  _, _, body, = get('/outside')
  check('outside') do |p|
    expect(p, 'body', body, 'RuntimeError: Nginx::Filter::Body#data can only be used in an output body reader')
  end

  # The server level, a location of its own, and an SSI subrequest.
  _, _, body, seen = get('/inherit', port: SERVER_PORT)
  check('inherit') do |p|
    expect(p, 'body', body, 'inherited')
    expect(p, 'seen', seen, 'server:inherited;')
  end
  _, _, body, seen = get('/own', port: SERVER_PORT)
  check('own') do |p|
    expect(p, 'body', body, 'own')
    expect(p, 'seen', seen, 'own:own;')
  end
  _, _, body, seen = get('/ssi', port: SERVER_PORT)
  check('ssi') do |p|
    expect(p, 'body', body, 'before middle after')
    expect(p, 'seen', seen, 'server:before <!--# include virtual="/inc/part" --> after;sub:middle;')
  end
rescue StandardError => e
  out('error', "#{e.class}: #{e.message}")
  exit 1
end

upstream = Upstream.new(UPSTREAM_PORT)
begin
  run
ensure
  upstream.stop
end

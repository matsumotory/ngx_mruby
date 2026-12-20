# The MCP gateway parts, part A (Nginx::MCP, mrbgems/mcp): the acceptance
# test of section 3.7 of docs/proposals/archive/mcp-gateway.md and the sample of
# docs/guides/mcp-gateway.md. Config: test/conf/conf.d/104-mcp-gateway.conf
# (the gateway on port 18239, the stand-in of the MCP service on 18243) and
# test/conf/workers/mcp_limit.conf (the mode "mcp_limit" of
# test/t/cases/_workers.rb, for the limit across several workers).
#
# The tokens are made at run time as NAME.RANDOM; the stand-in of the
# validation (test/html/mcp_validate.rb) answers with the subject NAME.

require 'json'
require 'securerandom'

t = SimpleTest.new "ngx_mruby test: the MCP gateway parts"

MCP_LOG = File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'mcp_gateway.log')

def mcp_token(name)
  "#{name}.#{SecureRandom.hex(16)}"
end

# Splits raw response bytes into the status line, the header fields (names in
# lower case) and the body, decoding a chunked body.
def mcp_parse(raw)
  head, body = raw.split("\r\n\r\n", 2)
  lines = head.to_s.split("\r\n")
  fields = {}
  lines[1..-1].to_a.each do |l|
    name, value = l.split(':', 2)
    fields[name.downcase] = value.to_s.strip
  end
  body = body.to_s
  if fields['transfer-encoding'] == 'chunked'
    decoded = ''
    rest = body
    loop do
      size_line, rest = rest.split("\r\n", 2)
      size = size_line.to_s.to_i(16)
      break if size == 0
      decoded += rest.to_s.byteslice(0, size).to_s
      rest = rest.to_s.byteslice(size + 2, rest.to_s.bytesize).to_s
    end
    body = decoded
  end
  [lines[0].to_s, fields, body]
end

# The JSON-RPC request of method with params and the headers of revision
# 2026-07-28 that a client sends. headers replaces or removes (nil) them.
def mcp_request(path, id, method, params, token: nil, headers: {}, version: '2026-07-28')
  params = params.merge('_meta' => {
    'io.modelcontextprotocol/protocolVersion' => version,
    'io.modelcontextprotocol/clientInfo' => { 'name' => 'example-agent', 'version' => '1.0.0' },
    'io.modelcontextprotocol/clientCapabilities' => {},
  })
  body = JSON.generate('jsonrpc' => '2.0', 'id' => id, 'method' => method, 'params' => params)
  fields = {
    'Content-Type' => 'application/json',
    'Accept' => 'application/json, text/event-stream',
    'MCP-Protocol-Version' => version,
    'Mcp-Method' => method,
  }
  fields['Mcp-Name'] = params['name'] || params['uri'] if %w[tools/call resources/read prompts/get].include?(method)
  fields['Authorization'] = "Bearer #{token}" if token
  fields.merge!(headers)
  mcp_raw(path, body, fields)
end

# Each request to 18239 writes one line of the access log. MCP_SENT counts
# them, from the lines that the log had before this case.
MCP_SENT = [File.exist?(MCP_LOG) ? File.read(MCP_LOG).count("\n") : 0]

def mcp_raw(path, body, fields)
  MCP_SENT[0] += 1
  head = "POST #{path} HTTP/1.1\r\nHost: 127.0.0.1:18239\r\n"
  fields.each { |name, value| Array(value).each { |v| head += "#{name}: #{v}\r\n" } }
  head += "Content-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n"
  started = Time.now
  status, raw = tcp_client(18239, head + body)
  got_status, got_fields, got_body = mcp_parse(raw)
  { conn: status, status: got_status, fields: got_fields, body: got_body, seconds: Time.now - started }
end

# The limits count in fixed windows that end on the minute and on the hour.
# A case whose calls must fall into one window starts when at least
# `needed` seconds of the window are left, so that a slow run (under
# valgrind) does not cross its end.
def mcp_wait_for_window(seconds, needed)
  left = seconds - Time.now.to_i % seconds
  sleep(left + 1) if left < needed
end

def mcp_error(res)
  JSON.parse(res[:body])['error'] rescue nil
end

def mcp_backend_count(key)
  _, raw = tcp_client(18243, "GET /count HTTP/1.1\r\nHost: 127.0.0.1:18243\r\nX-Count: #{key}\r\nConnection: close\r\n\r\n")
  mcp_parse(raw)[2].to_i
end

# The lines that nginx appended to the access log since offset. nginx can
# close the connection before it writes the line, so wait for it.
def mcp_log_since(offset, lines)
  text = ''
  50.times do
    text = File.open(MCP_LOG) { |f| f.seek(offset); f.read.to_s }
    break if text.count("\n") >= lines
    sleep 0.1
  end
  text
end

# The size of the access log once it has the line of every request sent so
# far: nginx can write the line of a request after its client has the
# answer.
def mcp_log_size
  50.times do
    break if File.exist?(MCP_LOG) && File.read(MCP_LOG).count("\n") >= MCP_SENT[0]
    sleep 0.1
  end
  File.exist?(MCP_LOG) ? File.size(MCP_LOG) : 0
end

# The sample of the guide: a tools/call whose Mcp-Name names another tool
# than the body gets the 400 of mcp_gateway.response, compared as the
# guides case compares its samples (the status line, the headers that the
# file lists, and the whole body, without the line end of the file).
t.assert('mcp gateway: sample', 'mcp_gateway.request to 18239 gets mcp_gateway.response') do
  lines = File.open(html_path('mcp_gateway.request')) { |f| f.read }.split("\n", -1)
  blank = lines.index('')
  MCP_SENT[0] += 1
  status, raw = tcp_client(18239, lines[0...blank].join("\r\n") + "\r\n\r\n" + lines[(blank + 1)..-1].join("\n").chomp)
  got_status, got_fields, got_body = mcp_parse(raw)
  expected = File.open(html_path('mcp_gateway.response')) { |f| f.read }.split("\n", -1)
  eblank = expected.index('')
  t.assert_equal 'EOF', status
  t.assert_equal expected[0], got_status
  expected[1...eblank].each do |field|
    name, value = field.split(':', 2)
    t.assert_equal value.strip, got_fields[name.downcase]
  end
  t.assert_equal expected[(eblank + 1)..-1].join("\n").chomp, got_body
end

reader = mcp_token('reader')
search = { 'name' => 'search_documents', 'arguments' => { 'query' => 'release notes' } }

t.assert('mcp gateway: check', 'a tools/call whose headers agree with the body reaches the service') do
  res = mcp_request('/mcp', 7, 'tools/call', search, token: reader)
  t.assert_equal 'HTTP/1.1 200 OK', res[:status]
  t.assert_equal({ 'jsonrpc' => '2.0', 'id' => 7, 'result' => { 'resultType' => 'complete', 'content' => [{ 'type' => 'text', 'text' => '2 documents' }] } },
                 JSON.parse(res[:body]))
end

t.assert('mcp gateway: check', 'an Mcp-Name in the Base64 form is decoded before the comparison') do
  encoded = '=?base64?' + ['search_documents'].pack('m0') + '?='
  res = mcp_request('/mcp', 8, 'tools/call', search.merge('arguments' => { 'query' => 'base64' }), token: reader, headers: { 'Mcp-Name' => encoded })
  t.assert_equal 'HTTP/1.1 200 OK', res[:status]
end

{
  'Mcp-Method' => [{ 'Mcp-Method' => 'tools/list' }, 'the header Mcp-Method does not match the body'],
  'a missing Mcp-Method' => [{ 'Mcp-Method' => nil }, 'the header Mcp-Method is missing'],
  'a missing Mcp-Name' => [{ 'Mcp-Name' => nil }, 'the header Mcp-Name is missing'],
  'an invalid Base64 form of Mcp-Name' => [{ 'Mcp-Name' => '=?base64?not base64?=' }, 'the header Mcp-Name does not match the body'],
  'MCP-Protocol-Version' => [{ 'MCP-Protocol-Version' => '2025-11-25' }, 'the header MCP-Protocol-Version does not match the body'],
  'Mcp-Name given twice' => [{ 'Mcp-Name' => %w[search_documents search_documents] }, 'the header Mcp-Name appears more than once'],
  'Mcp-Method given twice' => [{ 'Mcp-Method' => %w[tools/call tools/call] }, 'the header Mcp-Method appears more than once'],
  'MCP-Protocol-Version given twice' => [{ 'MCP-Protocol-Version' => %w[2026-07-28 2026-07-28] }, 'the header MCP-Protocol-Version appears more than once'],
}.each do |what, (headers, why)|
  t.assert('mcp gateway: check', "#{what}: 400 and -32020, before the token is checked") do
    res = mcp_request('/mcp', 9, 'tools/call', search, headers: headers)
    t.assert_equal 'HTTP/1.1 400 Bad Request', res[:status]
    t.assert_equal 'application/json', res[:fields]['content-type']
    t.assert_equal({ 'jsonrpc' => '2.0', 'id' => 9, 'error' => { 'code' => -32020, 'message' => "Header mismatch: #{why}" } }, JSON.parse(res[:body]))
  end
end

t.assert('mcp gateway: check', 'a protocol version that the endpoint does not accept: 400 and -32022 with the supported versions') do
  res = mcp_request('/mcp', 10, 'tools/list', {}, token: reader, version: '2025-11-25')
  t.assert_equal 'HTTP/1.1 400 Bad Request', res[:status]
  t.assert_equal({ 'code' => -32022, 'message' => 'Unsupported protocol version', 'data' => { 'supported' => ['2026-07-28'], 'requested' => '2025-11-25' } }, mcp_error(res))
end

t.assert('mcp gateway: check', 'a request without any version, which only an endpoint that serves 2025-03-26 takes for that revision: 400 and -32020') do
  res = mcp_raw('/mcp', '{"jsonrpc":"2.0","id":11,"method":"tools/list"}', { 'Content-Type' => 'application/json' })
  t.assert_equal 'HTTP/1.1 400 Bad Request', res[:status]
  t.assert_equal({ 'code' => -32020, 'message' => 'Header mismatch: the header MCP-Protocol-Version is missing' }, mcp_error(res))
end

t.assert('mcp gateway: check', 'a body that is not JSON: 400 and -32700 without an id') do
  res = mcp_raw('/mcp', '{"jsonrpc":"2.0",', { 'Content-Type' => 'application/json' })
  t.assert_equal 'HTTP/1.1 400 Bad Request', res[:status]
  t.assert_equal({ 'jsonrpc' => '2.0', 'error' => { 'code' => -32700, 'message' => 'Parse error' } }, JSON.parse(res[:body]))
end

t.assert('mcp gateway: check', 'a request without a token that the validation accepts: 401') do
  res = mcp_request('/mcp', 12, 'tools/call', search)
  t.assert_equal 'HTTP/1.1 401 Unauthorized', res[:status]
  t.assert_equal 'Bearer', res[:fields]['www-authenticate']
end

# The limit: 5 requests per principal and tool in each hour. The sixth call
# of search_documents (with other arguments each time, so that it is no
# repeated call) gets 429 with the RateLimit headers.
t.assert('mcp gateway: limit', 'the sixth call of a principal to one tool gets 429 with RateLimit, RateLimit-Policy and Retry-After') do
  mcp_wait_for_window(3600, 60)
  limited = mcp_token('limited')
  answers = (1..6).map do |i|
    mcp_request('/mcp', 20 + i, 'tools/call', search.merge('arguments' => { 'query' => "query #{i}" }), token: limited)
  end
  t.assert_equal ['HTTP/1.1 200 OK'] * 5 + ['HTTP/1.1 429 Too Many Requests'], answers.map { |a| a[:status] }
  last = answers.last
  reset = last[:fields]['retry-after'].to_i
  t.assert_true reset >= 1 && reset <= 3600, "Retry-After: #{reset}"
  t.assert_equal '"mcp";q=5;w=3600', last[:fields]['ratelimit-policy']
  t.assert_equal "\"mcp\";a=0;w=#{reset}", last[:fields]['ratelimit']
  t.assert_equal({ 'code' => -31001, 'message' => 'Rate limit exceeded', 'data' => { 'limit' => 5, 'window' => 3600, 'retryAfter' => reset } }, mcp_error(last))
  t.assert_equal 26, JSON.parse(last[:body])['id']
  # another tool of the same principal is counted on its own
  t.assert_equal 'HTTP/1.1 200 OK', mcp_request('/mcp', 27, 'tools/call', { 'name' => 'write_note', 'arguments' => { 'text' => 'a' } }, token: limited)[:status]
end

# The repeated calls: the same tools/call with the same arguments twice in a
# minute passes, the third time it gets 429. The access log has the method,
# the tool and the result, and none of the values of the arguments.
t.assert('mcp gateway: repeated calls', 'the third identical call gets 429 and -31002, and the log has no value of the arguments') do
  mcp_wait_for_window(60, 30)
  agent = mcp_token('repeater')
  offset = mcp_log_size
  needle = "needle #{SecureRandom.hex(8)}"
  call = { 'name' => 'search_documents', 'arguments' => { 'query' => needle, 'limit' => 3 } }
  # the same arguments in another order of their keys are the same call
  same = { 'name' => 'search_documents', 'arguments' => { 'limit' => 3, 'query' => needle } }
  answers = [call, same, call].each_with_index.map { |c, i| mcp_request('/mcp', 30 + i, 'tools/call', c, token: agent) }
  t.assert_equal ['HTTP/1.1 200 OK', 'HTTP/1.1 200 OK', 'HTTP/1.1 429 Too Many Requests'], answers.map { |a| a[:status] }
  error = mcp_error(answers.last)
  t.assert_equal -31002, error['code']
  t.assert_equal 'The call repeats an earlier call with the same arguments', error['message']
  t.assert_equal answers.last[:fields]['retry-after'].to_i, error['data']['retryAfter']
  t.assert_true error['data']['retryAfter'] >= 1 && error['data']['retryAfter'] <= 60
  log = mcp_log_since(offset, 3)
  t.assert_equal [
    'POST /mcp 200 method=tools/call tool=search_documents client=example-agent/1.0.0 result=ok cache=-',
    'POST /mcp 200 method=tools/call tool=search_documents client=example-agent/1.0.0 result=ok cache=-',
    'POST /mcp 429 method=tools/call tool=search_documents client=example-agent/1.0.0 result=-31002 cache=-',
  ], log.split("\n")
  t.assert_false File.read(MCP_LOG).include?('needle'), 'the access log has a value of the arguments'
end

# The cache of tools/list: two requests within the ttlMs of the answer reach
# the service once; the second gets the result of the first with its own id
# and the milliseconds that are left.
t.assert('mcp gateway: cache', 'two requests of tools/list within the time to live reach the service once') do
  agent = mcp_token('lister')
  before = mcp_backend_count('/mcp tools/list')
  offset = mcp_log_size
  first = mcp_request('/mcp', 40, 'tools/list', {}, token: agent)
  second = mcp_request('/mcp', 41, 'tools/list', {}, token: agent)
  t.assert_equal 'HTTP/1.1 200 OK', first[:status]
  t.assert_equal 'HTTP/1.1 200 OK', second[:status]
  t.assert_equal 'application/json', second[:fields]['content-type']
  t.assert_equal before + 1, mcp_backend_count('/mcp tools/list')
  a = JSON.parse(first[:body])
  b = JSON.parse(second[:body])
  t.assert_equal 41, b['id']
  t.assert_equal a['result']['tools'], b['result']['tools']
  t.assert_equal 'public', b['result']['cacheScope']
  t.assert_true b['result']['ttlMs'] > 0 && b['result']['ttlMs'] <= 60000, "ttlMs: #{b['result']['ttlMs']}"
  # another token of another principal gets the public answer from the cache
  third = mcp_request('/mcp', 42, 'tools/list', {}, token: mcp_token('other'))
  t.assert_equal 42, JSON.parse(third[:body])['id']
  t.assert_equal before + 1, mcp_backend_count('/mcp tools/list')
  t.assert_equal %w[cache=miss cache=hit cache=hit], mcp_log_since(offset, 3).split("\n").map { |l| l.split(' ').last }
end

t.assert('mcp gateway: cache', 'a private answer is returned for the same token only') do
  agent = mcp_token('private')
  before = mcp_backend_count('/mcp/private tools/list')
  first = mcp_request('/mcp/private', 50, 'tools/list', {}, token: agent)
  second = mcp_request('/mcp/private', 51, 'tools/list', {}, token: agent)
  t.assert_equal 'private', JSON.parse(second[:body])['result']['cacheScope']
  t.assert_equal before + 1, mcp_backend_count('/mcp/private tools/list')
  # the same principal with another token is another authorization context
  third = mcp_request('/mcp/private', 52, 'tools/list', {}, token: mcp_token('private'))
  t.assert_equal 'HTTP/1.1 200 OK', third[:status]
  t.assert_equal before + 2, mcp_backend_count('/mcp/private tools/list')
  t.assert_equal 'HTTP/1.1 200 OK', first[:status]
end

t.assert('mcp gateway: cache', 'an answer in an SSE stream is kept, and the next request gets it as JSON') do
  agent = mcp_token('streamer')
  before = mcp_backend_count('/mcp/sse tools/list')
  first = mcp_request('/mcp/sse', 60, 'tools/list', {}, token: agent)
  second = mcp_request('/mcp/sse', 61, 'tools/list', {}, token: agent)
  t.assert_equal 'text/event-stream', first[:fields]['content-type']
  t.assert_true first[:body].include?('notifications/progress')
  t.assert_equal 'application/json', second[:fields]['content-type']
  t.assert_equal %w[search_documents write_note], JSON.parse(second[:body])['result']['tools'].map { |tool| tool['name'] }
  t.assert_equal before + 1, mcp_backend_count('/mcp/sse tools/list')
end

t.assert('mcp gateway: cache', 'a page of another cursor is an entry of its own') do
  agent = mcp_token('pager')
  before = mcp_backend_count('/mcp tools/list')
  mcp_request('/mcp', 70, 'tools/list', { 'cursor' => 'page-2' }, token: agent)
  mcp_request('/mcp', 71, 'tools/list', { 'cursor' => 'page-2' }, token: agent)
  t.assert_equal 1, mcp_backend_count('/mcp tools/list page-2')
  t.assert_equal before, mcp_backend_count('/mcp tools/list')
end

t.assert('mcp gateway: cache', 'a tools/call is not cached') do
  agent = mcp_token('caller')
  before = mcp_backend_count('/mcp tools/call')
  call = search.merge('arguments' => { 'query' => 'not cached' })
  2.times { |i| t.assert_equal 'HTTP/1.1 200 OK', mcp_request('/mcp', 72 + i, 'tools/call', call, token: agent)[:status] }
  t.assert_equal before + 2, mcp_backend_count('/mcp tools/call')
end

# The answers that the cache neither keeps nor returns reach the service
# each time: a retry with requestState, an interim result (input_required),
# a result larger than the max_size of the cache (64 KiB), and a request
# without an id.
{
  'a retry with requestState' => ['retry', { 'requestState' => 'opaque' }],
  'an interim result' => ['input-required', {}],
  'a result larger than the max_size of the cache' => ['large', {}],
}.each_with_index do |(what, (cursor, extra)), i|
  t.assert('mcp gateway: cache', "#{what} is not cached") do
    agent = mcp_token("uncached#{i}")
    2.times { |k| t.assert_equal 'HTTP/1.1 200 OK', mcp_request('/mcp', 90 + i * 2 + k, 'tools/list', { 'cursor' => cursor }.merge(extra), token: agent)[:status] }
    t.assert_equal 2, mcp_backend_count("/mcp tools/list #{cursor}")
  end
end

t.assert('mcp gateway: cache', 'a request without an id is not answered from the cache') do
  agent = mcp_token('noid')
  mcp_request('/mcp', 96, 'tools/list', { 'cursor' => 'noid' }, token: agent)
  t.assert_equal 1, mcp_backend_count('/mcp tools/list noid')
  body = JSON.generate('jsonrpc' => '2.0', 'method' => 'tools/list',
                       'params' => { 'cursor' => 'noid', '_meta' => { 'io.modelcontextprotocol/protocolVersion' => '2026-07-28' } })
  res = mcp_raw('/mcp', body, { 'Content-Type' => 'application/json', 'MCP-Protocol-Version' => '2026-07-28',
                                'Mcp-Method' => 'tools/list', 'Authorization' => "Bearer #{agent}" })
  t.assert_equal 'HTTP/1.1 200 OK', res[:status]
  t.assert_equal 2, mcp_backend_count('/mcp tools/list noid')
end

# A slow, a closed and a stopped service: a JSON-RPC error with Retry-After
# and the status of each case.
t.assert('mcp gateway: unavailable', 'a service that sends no header within 1 second: 504, -31003 and Retry-After') do
  res = mcp_request('/mcp/slow', 80, 'tools/call', search, token: mcp_token('slow'))
  t.assert_equal 'HTTP/1.1 504 Gateway Time-out', res[:status]
  t.assert_equal '5', res[:fields]['retry-after']
  t.assert_equal 'application/json', res[:fields]['content-type']
  t.assert_equal({ 'jsonrpc' => '2.0', 'id' => 80, 'error' => { 'code' => -31003, 'message' => 'The MCP service did not answer in time' } }, JSON.parse(res[:body]))
  t.assert_true res[:seconds] < 4.5, "the answer took #{res[:seconds]} seconds"
end

t.assert('mcp gateway: unavailable', 'a service that closes the connection: 502 and -31003') do
  res = mcp_request('/mcp/down', 81, 'tools/call', search, token: mcp_token('down'))
  t.assert_equal 'HTTP/1.1 502 Bad Gateway', res[:status]
  t.assert_equal '5', res[:fields]['retry-after']
  t.assert_equal({ 'code' => -31003, 'message' => 'The MCP service cannot be reached' }, mcp_error(res))
end

t.assert('mcp gateway: unavailable', 'a service that the operator takes down: 503 and Retry-After 30') do
  offset = mcp_log_size
  res = mcp_request('/mcp/maintenance', 82, 'tools/call', search)
  t.assert_equal 'HTTP/1.1 503 Service Temporarily Unavailable', res[:status]
  t.assert_equal '30', res[:fields]['retry-after']
  t.assert_equal({ 'jsonrpc' => '2.0', 'id' => 82, 'error' => { 'code' => -31003, 'message' => 'The MCP service is not available' } }, JSON.parse(res[:body]))
  t.assert_equal 'POST /mcp/maintenance 503 method=tools/call tool=search_documents client=example-agent/1.0.0 result=-31003 cache=-', mcp_log_since(offset, 1).chomp
end

# The limit across the four workers of one nginx (test/conf/workers/mcp_limit.conf):
# of 40 calls of one principal to one tool, sent from several connections at
# the same time, 10 pass and 30 get 429, from more than one worker.
lim = workers_nginx('mcp_limit')
t.assert('mcp gateway: limit', 'the limit holds across four workers') do
  t.assert_nil (lim['error'] || [])[0]
  answers = lim['answer'] || []
  t.assert_equal 40, answers.size
  tally = answers.map { |a| a.split('|')[0] }.tally
  t.assert_equal({ '200' => 10, '429' => 30 }, tally)
  pids = answers.map { |a| a.split('|')[1] }.uniq
  t.assert_true pids.size >= 2, "the answers came from the workers #{pids.join(',')}"
  t.assert_equal ['"mcp";q=10;w=3600'], answers.select { |a| a.start_with?('429') }.map { |a| a.split('|')[2] }.uniq
  t.assert_equal 'master exited 0; 4 of 4 workers ended', (lim['exit'] || [])[0]
  t.assert_equal '0', (lim['error_lines'] || [])[0]
  (lim['valgrind'] || []).each { |summary| t.assert_equal '0', summary.split(':', 2)[1] }
  t.assert_nil (lim['sanitizer'] || [])[0]
end

t.report

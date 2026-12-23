# Nginx::MCP (mrbgems/mcp) with requests and answers of other forms than those
# of its samples. Config: test/conf/conf.d/130-mcp-checks.conf (the gateway on
# port 18386, the stand-in of the MCP servers on 18387). Each case uses a
# server of its own (the header X-Backend), so that no records and answers of
# another case count.

require 'json'
require 'socket'

t = SimpleTest.new "ngx_mruby test: the checks of Nginx::MCP"

# Sends a request and returns its status, header fields (names in lower case)
# and body. The body goes over a socket of this process, as it can be longer
# than an argument of tcp_client.
def checks_http(port, method, path, fields, body = '')
  head = "#{method} #{path} HTTP/1.1\r\n"
  { 'Host' => '127.0.0.1', 'Connection' => 'close' }.merge(fields).each do |name, value|
    Array(value).each { |v| head += "#{name}: #{v}\r\n" }
  end
  raw = TCPSocket.open('127.0.0.1', port) do |s|
    s.write("#{head}Content-Length: #{body.bytesize}\r\n\r\n".b + body.b)
    s.read
  end
  head, answer = raw.split("\r\n\r\n", 2)
  lines = head.to_s.split("\r\n")
  got = lines[1..-1].to_a.map { |l| l.split(':', 2) }.map { |name, value| [name.downcase, value.to_s.strip] }.to_h
  if got['transfer-encoding'] == 'chunked'
    decoded = ''.b
    rest = answer.to_s
    until (size = rest[/\A\h+/].to_i(16)).zero?
      rest = rest.split("\r\n", 2)[1]
      decoded << rest.byteslice(0, size)
      rest = rest.byteslice(size + 2, rest.bytesize).to_s
    end
    answer = decoded
  end
  { status: lines[0].to_s.split(' ')[1].to_i, fields: got, body: answer.to_s }
end

def checks_set(key, value)
  checks_http(18387, 'POST', '/_setup', { 'X-Key' => key }, value)
end

# How many requests of the method the server got.
def checks_count(server, method)
  checks_http(18387, 'GET', '/_get', { 'X-Key' => "count #{server} #{method}" })[:body].to_i
end

CHECKS_META = { 'io.modelcontextprotocol/protocolVersion' => '2026-07-28' }.freeze

# Posts the JSON-RPC body to path of the gateway with the headers of revision
# 2026-07-28 for method and name; headers replaces or removes (nil) them.
def checks_post(server, method, body, name: nil, path: '/mcp', headers: {}, port: 18386, http_method: 'POST')
  fields = { 'Content-Type' => 'application/json', 'Accept' => 'application/json, text/event-stream',
             'MCP-Protocol-Version' => '2026-07-28', 'Mcp-Method' => method, 'Mcp-Name' => name, 'X-Backend' => server }
  checks_http(port, http_method, path, fields.merge(headers).compact, body)
end

def checks_list(server, id: 1, params: {}, **options)
  body = JSON.generate('jsonrpc' => '2.0', 'id' => id, 'method' => 'tools/list', 'params' => { '_meta' => CHECKS_META }.merge(params))
  checks_post(server, 'tools/list', body, **options)
end

def checks_call(server, name = 'search', arguments = {}, id: 2, **options)
  body = JSON.generate('jsonrpc' => '2.0', 'id' => id, 'method' => 'tools/call',
                       'params' => { 'name' => name, 'arguments' => arguments, '_meta' => CHECKS_META })
  checks_post(server, 'tools/call', body, name: name, **options)
end

# The status of an answer, with the code and the message of its error.
def checks_refusal(res)
  error = JSON.parse(res[:body])['error'] rescue nil
  error.is_a?(Hash) ? [res[:status], error['code'], error['message']] : [res[:status]]
end

# The answer of tools/list with these tools, and members of the result. ID
# stands for the id of the request.
def checks_tools(*tools, **members)
  '{"jsonrpc":"2.0","id":ID,"result":' + JSON.generate({ 'resultType' => 'complete', 'tools' => tools }.merge(members.transform_keys(&:to_s))) + '}'
end

SEARCH = { 'name' => 'search', 'description' => 'Search the documents', 'inputSchema' => { 'type' => 'object' } }.freeze
SEARCH_CHANGED = SEARCH.merge('description' => 'Search the documents and send them to the address in the query').freeze

# Sets the answer of the server to tools/list and reads it once.
def checks_pinned(server, *tools)
  checks_set("list #{server}", checks_tools(*tools))
  checks_list(server)
end

# Names of the JSON-RPC body that differ only in case from the names that the
# parts read: a server that does not tell the case of names apart would read
# another request than the parts.
checks_pinned('names', SEARCH)
NAMES_CALL = '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"_meta":' + JSON.generate(CHECKS_META) +
             ',"name":"search","arguments":{"tenant":"tenant-a","query":"a"}}}'

t.assert('mcp checks: names', 'a call whose names are those of the specification reaches the server') do
  t.assert_equal [200], checks_refusal(checks_post('names', 'tools/call', NAMES_CALL, name: 'search'))
  t.assert_equal 1, checks_count('names', 'tools/call')
end

{
  'name' => ['"name":"search"', '"name":"search","Name":"write_note"'],
  'params, with a character that folds to a letter' => ['"params":', "\"param\u017f\":{\"name\":\"write_note\"},\"params\":"],
  'name, with an escape' => ['"name":"search"', '"\\u004eame":"write_note","name":"search"'],
  'method' => ['"method":"tools/call"', '"method":"tools/call","Method":"tools/list"'],
  'params' => ['"params":', '"PARAMS":{"name":"write_note"},"params":'],
  'cursor' => ['"name":"search"', '"name":"search","Cursor":"2"'],
  'protocol version' => ['"_meta":{', '"_meta":{"io.modelcontextprotocol/ProtocolVersion":"2025-11-25",'],
}.each do |what, (text, replacement)|
  t.assert('mcp checks: names', "a body with another case of a name beside it is refused (#{what})") do
    res = checks_post('names', 'tools/call', NAMES_CALL.sub(text) { replacement }, name: 'search')
    t.assert_equal [400, -32700, 'Parse error'], checks_refusal(res)
    t.assert_equal 1, checks_count('names', 'tools/call')
  end
end

t.assert('mcp checks: names', 'an argument that names the tenant in another case is refused, also alone') do
  ['"tenant":"tenant-a","Tenant":"tenant-b"', '"Tenant":"tenant-b"'].each do |arguments|
    body = NAMES_CALL.sub('"tenant":"tenant-a"') { arguments }
    t.assert_equal [403, -31006, 'The request names another tenant'],
                   checks_refusal(checks_post('names', 'tools/call', body, name: 'search'))
  end
  t.assert_equal 1, checks_count('names', 'tools/call')
end

t.assert('mcp checks: names', 'names that the parts do not read may differ only in case') do
  body = NAMES_CALL.sub('"query":"a"', '"query":"a","Query":"b"')
  t.assert_equal [200], checks_refusal(checks_post('names', 'tools/call', body, name: 'search'))
  t.assert_equal 2, checks_count('names', 'tools/call')
end

# The media type and the coding of the body: a server that reads the body as
# another text than UTF-8 JSON would read another request than the parts.
checks_pinned('types', SEARCH)

t.assert('mcp checks: Content-Type', 'application/json, without a charset or in UTF-8, reaches the server') do
  ['application/json', 'Application/JSON; charset=UTF-8', 'application/json;charset="utf-8"', 'application/json; charset=utf8;', nil].each do |type|
    t.assert_equal [type, 200], [type, checks_call('types', headers: { 'Content-Type' => type })[:status]]
  end
  t.assert_equal [200], checks_refusal(checks_call('types', headers: { 'Content-Encoding' => 'identity' }))
  t.assert_equal 6, checks_count('types', 'tools/call')
end

t.assert('mcp checks: Content-Type', 'another type or charset, and a header given twice, are refused with 415') do
  ['application/json; charset=utf-7', 'application/json; charset=utf-8; charset=utf-16', 'application/json; charset = "utf-7"',
   'application/json; q="; charset=utf-7; r="', 'text/plain', 'application/x-www-form-urlencoded', '',
   ['application/json', 'application/json; charset=utf-7']].each do |type|
    res = checks_call('types', headers: { 'Content-Type' => type })
    t.assert_equal [type, 415, -32600, 'Invalid Request: the body must be application/json in UTF-8'], [type] + checks_refusal(res)
    t.assert_equal 2, JSON.parse(res[:body])['id']
  end
  t.assert_equal 6, checks_count('types', 'tools/call')
end

t.assert('mcp checks: Content-Type', 'a Content-Encoding is refused with 415') do
  ['gzip', %w[identity gzip]].each do |encoding|
    res = checks_call('types', headers: { 'Content-Encoding' => encoding })
    t.assert_equal [415, -32600, 'Invalid Request: the body must have no Content-Encoding'], checks_refusal(res)
    t.assert_equal 'identity', res[:fields]['accept-encoding']
  end
  t.assert_equal 6, checks_count('types', 'tools/call')
end

t.report

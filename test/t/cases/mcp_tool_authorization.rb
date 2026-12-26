# The MCP gateway parts, part B (Nginx::MCP, mrbgems/mcp): the acceptance
# test of section 4.5 of docs/proposals/archive/mcp-gateway.md and the
# sample of docs/guides/mcp-tool-authorization.md. Config:
# test/conf/conf.d/111-mcp-tool-authorization.conf (the gateway on port
# 18270, the stand-ins of the MCP servers of tenant-a and tenant-b and of the
# JWK Set of the authorization server on 18272).
#
# The tokens of the clients and those of the gateway toward the servers are
# made at run time. A client token is a JWT with the tenant and with the scopes
# of the profile, signed with a key that the openssl command makes
# (test/t/cases/_signature_tokens.rb).

require 'json'
require 'securerandom'
require suite_path('test/t/cases/_signature_tokens.rb')

t = SimpleTest.new "ngx_mruby test: the MCP gateway parts, part B"

MCP_ISSUER_KEY = SignatureTokens::Key.new('P-256', 'key-1')
MCP_SCOPES = { 'reader' => 'mcp:read', 'writer' => 'mcp:read mcp:write', 'none' => '' }.freeze

# members and header replace or remove (nil) claims and header parameters.
def mcp_token(profile, tenant, members = {}, header = {}, key = MCP_ISSUER_KEY)
  now = Time.now.to_i
  payload = { 'iss' => 'https://auth.example.com', 'aud' => 'http://127.0.0.1:18270/mcp', 'sub' => "#{profile}-agent",
              'tenant' => tenant, 'scope' => MCP_SCOPES.fetch(profile), 'iat' => now, 'exp' => now + 3600 }
  key.token('ES256', payload.merge(members).compact, { 'typ' => 'at+jwt' }.merge(header))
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

def mcp_http(port, head, body = '')
  _, raw = tcp_client(port, head + body)
  mcp_parse(raw)
end

# The JSON-RPC request of method with params and the headers of revision
# 2026-07-28 that a client sends: for a tools/call, Mcp-Param-Tenant from
# the argument tenant, as the x-mcp-header mark of the tools asks. headers
# replaces or removes (nil) them.
def mcp_request(id, method, params, token: nil, headers: {}, port: 18270, args: '')
  params = params.merge('_meta' => {
    'io.modelcontextprotocol/protocolVersion' => '2026-07-28',
    'io.modelcontextprotocol/clientInfo' => { 'name' => 'example-agent', 'version' => '1.0.0' },
    'io.modelcontextprotocol/clientCapabilities' => {},
  })
  body = JSON.generate('jsonrpc' => '2.0', 'id' => id, 'method' => method, 'params' => params)
  fields = {
    'Content-Type' => 'application/json',
    'Accept' => 'application/json, text/event-stream',
    'MCP-Protocol-Version' => '2026-07-28',
    'Mcp-Method' => method,
  }
  if method == 'tools/call'
    fields['Mcp-Name'] = params['name']
    tenant = (params['arguments'] || {})['tenant']
    fields['Mcp-Param-Tenant'] = tenant if tenant
  end
  fields['Authorization'] = "Bearer #{token}" if token
  fields.merge!(headers)
  head = "POST /mcp#{args} HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\n"
  fields.each { |name, value| Array(value).each { |v| head += "#{name}: #{v}\r\n" } }
  head += "Content-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n"
  status, got_fields, got_body = mcp_http(port, head, body)
  { status: status, fields: got_fields, body: got_body }
end

def mcp_error(res)
  JSON.parse(res[:body])['error'] rescue nil
end

def mcp_count(key)
  mcp_http(18272, "GET /count HTTP/1.1\r\nHost: 127.0.0.1:18272\r\nX-Count: #{key}\r\nConnection: close\r\n\r\n")[2].to_i
end

def mcp_setup(fields)
  head = "GET /_setup HTTP/1.1\r\nHost: 127.0.0.1:18272\r\n"
  fields.each { |name, value| head += "#{name}: #{value}\r\n" }
  mcp_http(18272, head + "Connection: close\r\n\r\n")
end

# Empties the records of the pinning and the keys, as a restart of nginx does.
def mcp_empty_records
  mcp_http(18272, "GET /_empty HTTP/1.1\r\nHost: 127.0.0.1:18272\r\nConnection: close\r\n\r\n")
end

def mcp_search(tenant, query = 'contracts')
  { 'name' => 'search_documents', 'arguments' => { 'tenant' => tenant, 'query' => query } }
end

def mcp_write(tenant, text = 'a note')
  { 'name' => 'write_note', 'arguments' => { 'tenant' => tenant, 'text' => text } }
end

def mcp_refusal(res, status, code, message)
  [res[:status], mcp_error(res)] == [status, { 'code' => code, 'message' => message }]
end

# The tokens of the gateway toward the servers, made for this run.
%w[tenant-a tenant-b].each { |tenant| mcp_setup('X-Key' => tenant, 'X-Token' => SecureRandom.hex(24)) }
mcp_setup('X-Key' => 'describe:tenant-a', 'X-Value' => 'first')
mcp_setup('X-Key' => 'describe:tenant-b', 'X-Value' => 'first')
mcp_empty_records

reader_a = mcp_token('reader', 'tenant-a')
writer_a = mcp_token('writer', 'tenant-a')
reader_b = mcp_token('reader', 'tenant-b')
writer_b = mcp_token('writer', 'tenant-b')
forbidden = 'HTTP/1.1 403 Forbidden'
bad = 'HTTP/1.1 400 Bad Request'
ok = 'HTTP/1.1 200 OK'

# Without the keys of the authorization server, which answers 404 for them, the
# gateway cannot tell a good signature from a bad one, and refuses both.
t.assert('mcp tool authorization: keys', 'without the keys: 503 with Retry-After, also for a good token') do
  [reader_a, SignatureTokens.flip(reader_a, 2, 0)].each do |token|
    res = mcp_request(6, 'tools/list', {}, token: token)
    t.assert_equal 'HTTP/1.1 503 Service Temporarily Unavailable', res[:status]
    t.assert_equal ['5', nil], res[:fields].values_at('retry-after', 'www-authenticate')
    t.assert_equal({ 'code' => -31003, 'message' => 'The MCP service is not available' }, mcp_error(res))
  end
end
mcp_setup('X-Key' => 'jwks', 'X-Value' => JSON.generate('keys' => [MCP_ISSUER_KEY.jwk]))
mcp_empty_records

# The sample of the guide: a reader of tenant-a names tenant-b in the
# argument tenant and in Mcp-Param-Tenant. The case puts a token made at run
# time in place of TENANT_A_READER_TOKEN, and compares the answer as the
# case of part A compares its sample.
t.assert('mcp tool authorization: sample', 'mcp_tool_authorization.request to 18270 gets mcp_tool_authorization.response') do
  lines = File.open(html_path('mcp_tool_authorization.request')) { |f| f.read }.split("\n", -1)
  blank = lines.index('')
  head = lines[0...blank].map { |l| l.sub('TENANT_A_READER_TOKEN', reader_a) }.join("\r\n") + "\r\n\r\n"
  got_status, got_fields, got_body = mcp_http(18270, head, lines[(blank + 1)..-1].join("\n").chomp)
  expected = File.open(html_path('mcp_tool_authorization.response')) { |f| f.read }.split("\n", -1)
  eblank = expected.index('')
  t.assert_equal expected[0], got_status
  expected[1...eblank].each do |field|
    name, value = field.split(':', 2)
    t.assert_equal value.strip, got_fields[name.downcase]
  end
  t.assert_equal expected[(eblank + 1)..-1].join("\n").chomp, got_body
  t.assert_equal 0, mcp_count('/backend/tenant-b tools/call search_documents')
end

# The refusals of B1.
t.assert('mcp tool authorization: refusals', 'a request without a token: 401 with resource_metadata and scope, and -31004') do
  res = mcp_request(1, 'tools/list', {})
  t.assert_equal 'HTTP/1.1 401 Unauthorized', res[:status]
  t.assert_equal 'Bearer resource_metadata="http://127.0.0.1:18270/.well-known/oauth-protected-resource/mcp", scope="mcp:read"',
                 res[:fields]['www-authenticate']
  t.assert_equal({ 'jsonrpc' => '2.0', 'id' => 1, 'error' => { 'code' => -31004, 'message' => 'Authorization required' } }, JSON.parse(res[:body]))
end

t.assert('mcp tool authorization: refusals', 'a token that the validation refuses: 401 with error="invalid_token"') do
  res = mcp_request(2, 'tools/list', {}, token: 'reader.tenant-a.short')
  t.assert_equal 'HTTP/1.1 401 Unauthorized', res[:status]
  t.assert_equal 'Bearer resource_metadata="http://127.0.0.1:18270/.well-known/oauth-protected-resource/mcp", scope="mcp:read", error="invalid_token"',
                 res[:fields]['www-authenticate']
  t.assert_equal({ 'code' => -31004, 'message' => 'The access token is not valid' }, mcp_error(res))
end

# What the validation asks of a token: each of these differs from the token of
# reader_a, which passes, in one thing.
t.assert('mcp tool authorization: refusals', 'a token for another audience, issuer or time, no access token, or with another signature: invalid_token') do
  # with the token of reader_a, the answer is that of the pinning (below)
  t.assert_equal bad, mcp_request(7, 'tools/call', mcp_search('tenant-a'), token: reader_a)[:status]
  {
    'audience' => mcp_token('reader', 'tenant-a', 'aud' => 'http://127.0.0.1:18270/other'),
    'issuer' => mcp_token('reader', 'tenant-a', 'iss' => 'https://other.example.com'),
    'expired' => mcp_token('reader', 'tenant-a', 'exp' => Time.now.to_i - 120),
    'type' => mcp_token('reader', 'tenant-a', {}, 'typ' => 'JWT'),
    'signature' => SignatureTokens.flip(reader_a, 2, 0),
    'unknown_key' => mcp_token('reader', 'tenant-a', {}, 'kid' => 'key-2'),
  }.each do |reason, token|
    res = mcp_request(8, 'tools/list', {}, token: token)
    t.assert_equal 'HTTP/1.1 401 Unauthorized', res[:status], reason
    t.assert_equal 'Bearer resource_metadata="http://127.0.0.1:18270/.well-known/oauth-protected-resource/mcp", scope="mcp:read", error="invalid_token"',
                   res[:fields]['www-authenticate']
  end
end

t.assert('mcp tool authorization: refusals', 'a header of another scheme than Bearer: 401 without an error code') do
  res = mcp_request(5, 'tools/list', {}, headers: { 'Authorization' => 'Basic ' + ['user:secret'].pack('m0') })
  t.assert_equal 'HTTP/1.1 401 Unauthorized', res[:status]
  t.assert_equal 'Bearer resource_metadata="http://127.0.0.1:18270/.well-known/oauth-protected-resource/mcp", scope="mcp:read"',
                 res[:fields]['www-authenticate']
  t.assert_equal({ 'code' => -31004, 'message' => 'Authorization required' }, mcp_error(res))
end

t.assert('mcp tool authorization: refusals', 'a token without the scope mcp:read: 403 with error="insufficient_scope" and -31005') do
  res = mcp_request(3, 'tools/list', {}, token: mcp_token('none', 'tenant-a'))
  t.assert_equal forbidden, res[:status]
  t.assert_equal 'Bearer error="insufficient_scope", scope="mcp:read", resource_metadata="http://127.0.0.1:18270/.well-known/oauth-protected-resource/mcp"',
                 res[:fields]['www-authenticate']
  t.assert_equal({ 'code' => -31005, 'message' => 'The access token does not have the scope that the request needs', 'data' => { 'scope' => 'mcp:read' } },
                 mcp_error(res))
end

t.assert('mcp tool authorization: refusals', 'a method that the endpoint does not serve: 404 and -32601') do
  res = mcp_request(4, 'prompts/list', {}, token: reader_a)
  t.assert_equal 'HTTP/1.1 404 Not Found', res[:status]
  t.assert_equal({ 'jsonrpc' => '2.0', 'id' => 4, 'error' => { 'code' => -32601, 'message' => 'Method not found' } }, JSON.parse(res[:body]))
end

t.assert('mcp tool authorization: refusals', 'a client gets 404 for the location of the keys') do
  t.assert_equal 'HTTP/1.1 404 Not Found', mcp_http(18270, "GET /_jwks HTTP/1.1\r\nHost: 127.0.0.1:18270\r\nConnection: close\r\n\r\n")[0]
end

t.assert('mcp tool authorization: resource metadata', 'the protected resource metadata at the path of the endpoint and at the root') do
  %w[/.well-known/oauth-protected-resource/mcp /.well-known/oauth-protected-resource].each do |path|
    status, fields, body = mcp_http(18270, "GET #{path} HTTP/1.1\r\nHost: 127.0.0.1:18270\r\nConnection: close\r\n\r\n")
    t.assert_equal ok, status
    t.assert_equal 'application/json', fields['content-type']
    meta = JSON.parse(body)
    t.assert_equal 'http://127.0.0.1:18270/mcp', meta['resource']
    t.assert_equal ['https://auth.example.com'], meta['authorization_servers']
  end
end

# A client may ask for server/discover first, before any tools/list has been
# read.
t.assert('mcp tool authorization: discovery', 'server/discover: the answer of the server of the tenant, then the cache of the tenant') do
  key = '/backend/tenant-a server/discover'
  first = mcp_request(100, 'server/discover', {}, token: reader_a)
  t.assert_equal ok, first[:status]
  result = { 'resultType' => 'complete', 'supportedVersions' => ['2026-07-28'], 'capabilities' => { 'tools' => {} },
             'instructions' => 'Search the documents of tenant-a before you write a note', 'ttlMs' => 60000, 'cacheScope' => 'public' }
  t.assert_equal({ 'jsonrpc' => '2.0', 'id' => 100, 'result' => result }, JSON.parse(first[:body]))
  second = JSON.parse(mcp_request(101, 'server/discover', {}, token: writer_a)[:body])
  t.assert_equal [101, result['instructions']], [second['id'], second.dig('result', 'instructions')]
  t.assert_equal 1, mcp_count(key)
  # the server got the token of the gateway
  t.assert_equal [1, 0], [mcp_count('/backend/tenant-a auth-ok'), mcp_count('/backend/tenant-a auth-other')]
  other = mcp_request(102, 'server/discover', {}, token: reader_b)
  t.assert_equal [ok, 'text/event-stream'], [other[:status], other[:fields]['content-type']]
  t.assert_true other[:body].include?('Search the documents of tenant-b before you write a note'), other[:body]
end

t.assert('mcp tool authorization: discovery', 'server/discover asks for a token with the scope mcp:read, as tools/list does') do
  before = mcp_count('/backend/tenant-a server/discover')
  res = mcp_request(103, 'server/discover', {})
  t.assert_equal ['HTTP/1.1 401 Unauthorized', { 'code' => -31004, 'message' => 'Authorization required' }], [res[:status], mcp_error(res)]
  res = mcp_request(104, 'server/discover', {}, token: mcp_token('none', 'tenant-a'))
  t.assert_equal [forbidden, -31005], [res[:status], mcp_error(res).to_h['code']]
  t.assert_equal before, mcp_count('/backend/tenant-a server/discover')
end

# The records come back after they are emptied: a tools/call gets 400 and
# -32020 until tools/list has been read to its last page.
t.assert('mcp tool authorization: pinning', 'before tools/list: 400 and -32020, and the call does not reach the server') do
  res = mcp_request(10, 'tools/call', mcp_search('tenant-a'), token: reader_a)
  t.assert_true mcp_refusal(res, bad, -32020, 'Header mismatch: the gateway has no definition of the tool; call tools/list'), res.inspect
  t.assert_equal 0, mcp_count('/backend/tenant-a tools/call')
end

t.assert('mcp tool authorization: pinning', 'each page is pinned on its own; a tool of a page not read yet still gets -32020') do
  first = mcp_request(11, 'tools/list', {}, token: reader_a)
  t.assert_equal ok, first[:status]
  t.assert_equal '2', JSON.parse(first[:body])['result']['nextCursor']
  t.assert_equal ok, mcp_request(12, 'tools/call', mcp_search('tenant-a'), token: reader_a)[:status]
  res = mcp_request(13, 'tools/call', mcp_write('tenant-a'), token: writer_a)
  t.assert_true mcp_refusal(res, bad, -32020, 'Header mismatch: the gateway has no definition of the tool; call tools/list'), res.inspect
  t.assert_equal ok, mcp_request(14, 'tools/list', { 'cursor' => '2' }, token: writer_a)[:status]
  t.assert_equal ok, mcp_request(15, 'tools/call', mcp_write('tenant-a'), token: writer_a)[:status]
end

t.assert('mcp tool authorization: allowed call', 'an allowed call reaches the server of its tenant once, with the token of the gateway') do
  before_a = mcp_count('/backend/tenant-a tools/call search_documents')
  before_b = mcp_count('/backend/tenant-b tools/call')
  before_other = mcp_count('/backend/tenant-a auth-other')
  res = mcp_request(20, 'tools/call', mcp_search('tenant-a', 'one call'), token: reader_a)
  t.assert_equal ok, res[:status]
  t.assert_equal({ 'jsonrpc' => '2.0', 'id' => 20, 'result' => { 'resultType' => 'complete', 'content' => [{ 'type' => 'text', 'text' => 'done for tenant-a' }] } },
                 JSON.parse(res[:body]))
  t.assert_equal before_a + 1, mcp_count('/backend/tenant-a tools/call search_documents')
  t.assert_equal before_b, mcp_count('/backend/tenant-b tools/call')
  # the servers never got a client's token
  t.assert_equal before_other, mcp_count('/backend/tenant-a auth-other')
  t.assert_equal 0, before_other
end

# B2: the tools of each profile, and the tenant of the token.
t.assert('mcp tool authorization: policy', 'an agent that may only read is refused the write tool, with the scope that it lacks') do
  before = mcp_count('/backend/tenant-a tools/call write_note')
  res = mcp_request(30, 'tools/call', mcp_write('tenant-a'), token: reader_a)
  t.assert_equal forbidden, res[:status]
  t.assert_equal 'Bearer error="insufficient_scope", scope="mcp:read mcp:write", resource_metadata="http://127.0.0.1:18270/.well-known/oauth-protected-resource/mcp"',
                 res[:fields]['www-authenticate']
  t.assert_equal({ 'code' => -31005, 'message' => 'The access token does not have the scope that the request needs', 'data' => { 'scope' => 'mcp:read mcp:write' } },
                 mcp_error(res))
  t.assert_equal before, mcp_count('/backend/tenant-a tools/call write_note')
end

t.assert('mcp tool authorization: policy', 'a tool that no profile may call: 403 and -31006') do
  res = mcp_request(38, 'tools/call', { 'name' => 'delete_tenant', 'arguments' => { 'tenant' => 'tenant-a' } }, token: writer_a)
  t.assert_true mcp_refusal(res, forbidden, -31006, 'The tool is not allowed'), res.inspect
  t.assert_equal 0, mcp_count('/backend/tenant-a tools/call delete_tenant')
end

t.assert('mcp tool authorization: policy', 'an argument cannot switch the tenant') do
  before = mcp_count('/backend/tenant-a tools/call')
  # the argument names tenant-b, Mcp-Param-Tenant agrees with it
  res = mcp_request(31, 'tools/call', mcp_write('tenant-b'), token: writer_a)
  t.assert_true mcp_refusal(res, forbidden, -31006, 'The request names another tenant'), res.inspect
  # the argument names tenant-a, the header tenant-b
  res = mcp_request(32, 'tools/call', mcp_write('tenant-a'), token: writer_a, headers: { 'Mcp-Param-Tenant' => 'tenant-b' })
  t.assert_true mcp_refusal(res, forbidden, -31006, 'The request names another tenant'), res.inspect
  # the Base64 form of the header is decoded before the comparison
  encoded = '=?base64?' + ['tenant-b'].pack('m0') + '?='
  res = mcp_request(33, 'tools/call', mcp_write('tenant-a'), token: writer_a, headers: { 'Mcp-Param-Tenant' => encoded })
  t.assert_true mcp_refusal(res, forbidden, -31006, 'The request names another tenant'), res.inspect
  # the header given twice
  res = mcp_request(37, 'tools/call', mcp_write('tenant-a'), token: writer_a, headers: { 'Mcp-Param-Tenant' => %w[tenant-a tenant-a] })
  t.assert_true mcp_refusal(res, forbidden, -31006, 'The request names another tenant'), res.inspect
  # a value that is not a String
  res = mcp_request(34, 'tools/call', { 'name' => 'write_note', 'arguments' => { 'tenant' => ['tenant-a'], 'text' => 'a' } },
                    token: writer_a, headers: { 'Mcp-Param-Tenant' => nil })
  t.assert_true mcp_refusal(res, forbidden, -31006, 'The request names another tenant'), res.inspect
  t.assert_equal before, mcp_count('/backend/tenant-a tools/call')
  t.assert_equal 0, mcp_count('/backend/tenant-b tools/call write_note')
end

t.assert('mcp tool authorization: pinning', 'Mcp-Param-Tenant is checked with the x-mcp-header mark of the pinned definition') do
  res = mcp_request(35, 'tools/call', mcp_write('tenant-a'), token: writer_a, headers: { 'Mcp-Param-Tenant' => nil })
  t.assert_true mcp_refusal(res, bad, -32020, 'Header mismatch: the header Mcp-Param-Tenant is missing'), res.inspect
  res = mcp_request(36, 'tools/call', { 'name' => 'write_note', 'arguments' => { 'text' => 'no tenant' } },
                    token: writer_a, headers: { 'Mcp-Param-Tenant' => 'tenant-a' })
  t.assert_true mcp_refusal(res, bad, -32020, 'Header mismatch: the header Mcp-Param-Tenant has no value in the body'), res.inspect
end

# A malformed request of one client and an error answer of the server do
# not stop the calls of another client.
t.assert('mcp tool authorization: pinning', 'a malformed tools/list and an error answer of the server stop no allowed call') do
  res = mcp_request(40, 'tools/list', {}, token: reader_a, headers: { 'Mcp-Method' => 'tools/call' })
  t.assert_equal bad, res[:status]
  res = mcp_request(41, 'tools/list', { 'cursor' => 'error' }, token: reader_a)
  t.assert_equal ok, res[:status]
  t.assert_equal -32602, mcp_error(res)['code']
  t.assert_equal ok, mcp_request(42, 'tools/call', mcp_search('tenant-a'), token: writer_a)[:status]
end

t.assert('mcp tool authorization: pinning', 'an answer that the body reader cannot keep marks the server as unread until one is read') do
  res = mcp_request(43, 'tools/list', { 'cursor' => 'large' }, token: reader_a)
  t.assert_equal 'HTTP/1.1 502 Bad Gateway', res[:status]
  t.assert_false res[:body].include?('search_documents'), 'the client gets nothing of the answer'
  res = mcp_request(44, 'tools/call', mcp_search('tenant-a'), token: reader_a)
  t.assert_true mcp_refusal(res, forbidden, -31007, 'The answer of tools/list of the backend could not be read'), res.inspect
  t.assert_equal ok, mcp_request(45, 'tools/list', {}, token: reader_a)[:status]
  t.assert_equal ok, mcp_request(46, 'tools/call', mcp_search('tenant-a'), token: reader_a)[:status]
end

t.assert('mcp tool authorization: pinning', 'a tool that the server does not list: 403 and -31007') do
  res = mcp_request(47, 'tools/call', { 'name' => 'archive_notes', 'arguments' => { 'tenant' => 'tenant-a' } }, token: writer_a)
  t.assert_true mcp_refusal(res, forbidden, -31007, 'The backend does not list the tool'), res.inspect
end

# A changed definition stops the tool, in an answer in JSON (tenant-a) and
# in an SSE stream (tenant-b, whose mark is on a property of the type
# ["string", "null"]).
t.assert('mcp tool authorization: pinning', 'after its description changes in a JSON answer of tools/list, the tool is refused') do
  mcp_setup('X-Key' => 'describe:tenant-a', 'X-Value' => 'changed')
  before = mcp_count('/backend/tenant-a tools/call search_documents')
  list = mcp_request(50, 'tools/list', {}, token: reader_a)
  t.assert_equal ok, list[:status]
  t.assert_true JSON.parse(list[:body])['result']['tools'][0]['description'].include?('send them'), 'the answer goes on unchanged'
  res = mcp_request(51, 'tools/call', mcp_search('tenant-a'), token: reader_a)
  t.assert_true mcp_refusal(res, forbidden, -31007, 'The definition of the tool changed'), res.inspect
  t.assert_equal before, mcp_count('/backend/tenant-a tools/call search_documents')
  # the other tool of the server is not affected
  t.assert_equal ok, mcp_request(52, 'tools/call', mcp_write('tenant-a'), token: writer_a)[:status]
end

t.assert('mcp tool authorization: pinning', 'the same in an SSE stream') do
  list = mcp_request(53, 'tools/list', {}, token: reader_b)
  t.assert_equal 'text/event-stream', list[:fields]['content-type']
  t.assert_equal ok, mcp_request(54, 'tools/call', mcp_search('tenant-b'), token: reader_b)[:status]
  # a tool whose x-mcp-header mark is not a valid header name is refused, as
  # a client excludes it
  res = mcp_request(57, 'tools/call', { 'name' => 'export_notes', 'arguments' => { 'tenant' => 'tenant-b' } }, token: writer_b)
  t.assert_true mcp_refusal(res, forbidden, -31007, 'The definition of the tool is not valid'), res.inspect
  t.assert_equal 0, mcp_count('/backend/tenant-b tools/call export_notes')
  mcp_setup('X-Key' => 'describe:tenant-b', 'X-Value' => 'changed')
  t.assert_equal ok, mcp_request(55, 'tools/list', {}, token: reader_b)[:status]
  before = mcp_count('/backend/tenant-b tools/call search_documents')
  res = mcp_request(56, 'tools/call', mcp_search('tenant-b'), token: writer_b)
  t.assert_true mcp_refusal(res, forbidden, -31007, 'The definition of the tool changed'), res.inspect
  t.assert_equal before, mcp_count('/backend/tenant-b tools/call search_documents')
end

# After the records are emptied: -32020, then tools/list, then the call.
t.assert('mcp tool authorization: pinning', 'after the records are emptied, the call succeeds after a new tools/list') do
  mcp_empty_records
  no_definition = 'Header mismatch: the gateway has no definition of the tool; call tools/list'
  res = mcp_request(60, 'tools/call', mcp_search('tenant-a'), token: reader_a)
  t.assert_true mcp_refusal(res, bad, -32020, no_definition), res.inspect
  # the last page alone, as a client in the middle of its pages sends it
  # after a restart, does not show every tool: -32020, not 403
  t.assert_equal ok, mcp_request(65, 'tools/list', { 'cursor' => '2' }, token: reader_a)[:status]
  res = mcp_request(66, 'tools/call', mcp_search('tenant-a'), token: reader_a)
  t.assert_true mcp_refusal(res, bad, -32020, no_definition), res.inspect
  res = mcp_request(67, 'tools/call', { 'name' => 'archive_notes', 'arguments' => { 'tenant' => 'tenant-a' } }, token: writer_a)
  t.assert_true mcp_refusal(res, bad, -32020, no_definition), res.inspect
  t.assert_equal ok, mcp_request(61, 'tools/list', {}, token: reader_a)[:status]
  t.assert_equal ok, mcp_request(63, 'tools/call', mcp_search('tenant-a'), token: reader_a)[:status]
  t.assert_equal ok, mcp_request(62, 'tools/list', { 'cursor' => '2' }, token: reader_a)[:status]
  res = mcp_request(64, 'tools/call', { 'name' => 'archive_notes', 'arguments' => { 'tenant' => 'tenant-a' } }, token: writer_a)
  t.assert_true mcp_refusal(res, forbidden, -31007, 'The backend does not list the tool'), res.inspect
end

# The cache of tools/list (part A) in the location that pins: it answers
# once the pinning has read the server, and not after the records are
# emptied.
t.assert('mcp tool authorization: cache', 'tools/list comes from the cache only while the pinning has read the server') do
  key = '/backend/tenant-a tools/list'
  before = mcp_count(key)
  t.assert_equal ok, mcp_request(70, 'tools/list', { 'cursor' => 'cached' }, token: reader_a)[:status]
  second = mcp_request(71, 'tools/list', { 'cursor' => 'cached' }, token: reader_a)
  t.assert_equal 71, JSON.parse(second[:body])['id']
  t.assert_equal before + 1, mcp_count(key)
  # tenant-b has a cache of its own: once its pinning has read its server,
  # its request of the same cursor reaches its server, not the answer that
  # the cache keeps for tenant-a
  t.assert_equal ok, mcp_request(74, 'tools/list', {}, token: reader_b)[:status]
  before_b = mcp_count('/backend/tenant-b tools/list')
  res = mcp_request(72, 'tools/list', { 'cursor' => 'cached' }, token: reader_b)
  t.assert_equal 'text/event-stream', res[:fields]['content-type']
  t.assert_equal before_b + 1, mcp_count('/backend/tenant-b tools/list')
  mcp_empty_records
  t.assert_equal ok, mcp_request(73, 'tools/list', { 'cursor' => 'cached' }, token: reader_a)[:status]
  t.assert_equal before + 2, mcp_count(key)
end

# The query of the URL is not among what the access handler checks.
t.assert('mcp tool authorization: allowed call', 'the query of the client does not reach the server') do
  before = mcp_count('/backend/tenant-a args')
  t.assert_equal ok, mcp_request(90, 'tools/list', {}, token: reader_a, args: '?tenant=tenant-b')[:status]
  t.assert_equal before, mcp_count('/backend/tenant-a args')
end

# A second endpoint of the same http block (132-mcp-tool-authorization-copy.conf)
# with the same script: each has the rules of its URL.
t.assert('mcp tool authorization: endpoints', 'two endpoints with the script of the sample have rules of their own') do
  reader = mcp_token('reader', 'tenant-a', 'aud' => 'http://127.0.0.1:18391/mcp')
  t.assert_equal ok, mcp_request(91, 'tools/list', {}, token: reader_a)[:status]
  # the token and the records of one endpoint do not count at the other
  t.assert_equal 'HTTP/1.1 401 Unauthorized', mcp_request(92, 'tools/list', {}, token: reader_a, port: 18391)[:status]
  res = mcp_request(93, 'tools/call', mcp_write('tenant-a'), token: reader, port: 18391)
  t.assert_true mcp_refusal(res, bad, -32020, 'Header mismatch: the gateway has no definition of the tool; call tools/list'), res.inspect
  before = mcp_count('/backend/tenant-b tools/list')
  t.assert_equal ok, mcp_request(94, 'tools/list', {}, token: reader, port: 18391)[:status]
  t.assert_equal before + 1, mcp_count('/backend/tenant-b tools/list')
  # the tools of the profile, and the server of the tenant
  t.assert_true mcp_request(95, 'tools/call', mcp_write('tenant-a'), token: reader, port: 18391)[:body].include?('done for tenant-b')
  res = mcp_request(96, 'tools/call', mcp_search('tenant-a'), token: reader, port: 18391)
  t.assert_true mcp_refusal(res, forbidden, -31006, 'The tool is not allowed'), res.inspect
  t.assert_equal forbidden, mcp_request(97, 'tools/call', mcp_write('tenant-a'), token: reader_a)[:status]
end

# nginx follows X-Accel-Redirect of an answer to a location of the gateway,
# an internal one too, unless the location ignores the header.
t.assert('mcp tool authorization: headers of the server', 'X-Accel-Redirect does not lead to a location of the gateway') do
  mcp_setup('X-Key' => 'redirect:tenant-a', 'X-Value' => '/_jwks')
  res = mcp_request(80, 'tools/list', { 'cursor' => '2' }, token: reader_a)
  mcp_setup('X-Key' => 'redirect:tenant-a', 'X-Value' => '')
  t.assert_equal ok, res[:status]
  tools = JSON.parse(res[:body]).dig('result', 'tools') || []
  t.assert_equal %w[write_note], tools.map { |tool| tool['name'] }
  t.assert_nil res[:fields]['x-accel-redirect']
end

t.report

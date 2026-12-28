# The sample of the guide "Show each MCP client its own tools"
# (docs/guides/mcp-tool-profiles.md): one MCP service behind a gateway that
# shows each client the tools of its profile. Configs:
# test/conf/conf.d/122-mcp-tool-profiles.conf (the gateway on port 18245),
# 123-mcp-document-service.conf (the stand-in of the service on 18244) and
# 124-mcp-tool-profiles-copies.conf (two copies of the gateway on 18246).
#
# The access tokens are made at run time, with the key pair of the issuer that
# test.sh makes (guide_verify_tokens.key).

require 'json'
require 'socket'
require 'zlib'
require suite_path('test/t/cases/_signature_tokens.rb')

t = SimpleTest.new "ngx_mruby test: the tool profiles of an MCP gateway"

module McpProfiles
  KEY = SignatureTokens::Key.new('P-256', 'key-1', html_path('guide_verify_tokens.key'))
  SURFACE = %w[search fetch search_documents get_document list_versions write_note purge_documents].freeze

  module_function

  # members replaces or removes (nil) claims, header the members of the header.
  def token(client, endpoint = '/mcp', members = {}, key = KEY, port: 18245, header: { 'typ' => 'at+jwt' })
    now = Time.now.to_i
    claims = { 'iss' => 'https://auth.example.com', 'aud' => "http://127.0.0.1:#{port}#{endpoint}", 'sub' => 'user-1',
               'client_id' => client, 'iat' => now, 'exp' => now + 3600 }
    key.token('ES256', claims.merge(members).compact, header)
  end

  # Splits raw response bytes into the status line, the header fields (names
  # in lower case) and the body, decoding a chunked body.
  def parse(raw)
    head, body = raw.to_s.split("\r\n\r\n", 2)
    lines = head.to_s.split("\r\n")
    fields = lines[1..-1].to_a.map { |l| l.split(':', 2) }.to_h { |name, value| [name.downcase, value.to_s.strip] }
    body = body.to_s
    if fields['transfer-encoding'] == 'chunked'
      decoded = ''
      while (m = body.match(/\A(\h+)\r\n/n)) && m[1].to_i(16) > 0
        size = m[1].to_i(16)
        decoded += body.byteslice(m[0].bytesize, size).to_s
        body = body.byteslice(m[0].bytesize + size + 2, body.bytesize).to_s
      end
      body = decoded
    end
    { status: lines[0].to_s, fields: fields, body: body, raw: raw.to_s }
  end

  # What the server sends to payload until it closes the connection; an empty
  # String when it closes the connection without a response.
  def exchange(port, payload)
    Socket.tcp('127.0.0.1', port, connect_timeout: 10) do |socket|
      socket.timeout = 60 if socket.respond_to?(:timeout=)
      socket.write(payload)
      socket.read
    end
  rescue Errno::ECONNRESET
    ''
  end

  def http(port, method, path, fields = {}, body = '')
    head = "#{method} #{path} HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\n"
    fields.each { |name, value| Array(value).each { |v| head += "#{name}: #{v}\r\n" } }
    head += "Content-Length: #{body.bytesize}\r\n" unless body.empty?
    parse(exchange(port, head + "Connection: close\r\n\r\n" + body))
  end

  # A request of revision 2026-07-28 to an endpoint of the gateway. headers
  # replaces or removes (nil) header fields, and message members of the
  # JSON-RPC request.
  def request(id, method, params = {}, token: nil, path: '/mcp', headers: {}, message: {}, port: 18245, verb: 'POST')
    params = params.merge('_meta' => {
      'io.modelcontextprotocol/protocolVersion' => '2026-07-28',
      'io.modelcontextprotocol/clientInfo' => { 'name' => 'example-agent', 'version' => '1.0.0' },
      'io.modelcontextprotocol/clientCapabilities' => {},
    })
    fields = { 'Content-Type' => 'application/json', 'Accept' => 'application/json, text/event-stream',
               'MCP-Protocol-Version' => '2026-07-28', 'Mcp-Method' => method }
    fields['Mcp-Name'] = params['name'] if method == 'tools/call'
    fields['Authorization'] = "Bearer #{token}" if token
    body = { 'jsonrpc' => '2.0', 'id' => id, 'method' => method, 'params' => params }.merge(message)
    body.delete('id') if message.key?('id') && message['id'] == :none
    http(port, verb, path, fields.merge(headers).compact, JSON.generate(body))
  end

  def call(id, tool, **options)
    request(id, 'tools/call', { 'name' => tool, 'arguments' => { 'id' => 'doc-1' } }, **options)
  end

  # What the stand-in keeps under key; an empty String when it has nothing.
  def value(key)
    http(18244, 'GET', '/count', { 'X-Key' => key })[:body]
  end

  def count(key)
    value(key).to_i
  end

  # Sets the answers of the stand-in to tools/list for the block, and takes
  # them back after it.
  def with(values)
    values.each { |key, value| http(18244, 'POST', '/_setup', { 'X-Key' => key }, value) }
    yield
  ensure
    values.each_key { |key| http(18244, 'POST', '/_setup', { 'X-Key' => key }) }
  end

  def json(res)
    JSON.parse(res[:body])
  rescue JSON::ParserError
    nil
  end

  def names(res)
    json(res)['result']['tools'].map { |tool| tool['name'] }
  end

  def tool(name, members = {})
    { 'name' => name, 'inputSchema' => { 'type' => 'object' } }.merge(members)
  end

  def page(names, members = {})
    { 'resultType' => 'complete', 'tools' => names.map { |name| tool(name) } }.merge(members)
  end
end

research = McpProfiles.token('research-app')
desk = McpProfiles.token('desk-agent')
ok = 'HTTP/1.1 200 OK'
search_tools = %w[search fetch]
document_tools = %w[search_documents get_document list_versions]
unreadable = { 'code' => -31003, 'message' => 'The answer of the MCP service cannot be read' }

t.assert('mcp tool profiles: sample', 'mcp_tool_profiles.request to 18245 gets mcp_tool_profiles.response') do
  lines = File.binread(html_path('mcp_tool_profiles.request')).split("\n", -1)
  blank = lines.index('')
  head = lines[0...blank].map { |l| l.sub('RESEARCH_APP_TOKEN', research) }.join("\r\n") + "\r\n\r\n"
  got = McpProfiles.parse(McpProfiles.exchange(18245, head + lines[(blank + 1)..-1].join("\n").chomp))
  expected = File.binread(html_path('mcp_tool_profiles.response')).split("\n", -1)
  eblank = expected.index('')
  t.assert_equal expected[0], got[:status]
  expected[1...eblank].each do |field|
    name, value = field.split(':', 2)
    t.assert_equal value.strip, got[:fields][name.downcase]
  end
  t.assert_equal expected[(eblank + 1)..-1].join("\n").chomp, got[:body]
end

t.assert('mcp tool profiles: list', 'the client of the token decides the tools at /mcp') do
  # the service itself lists more than either
  direct = McpProfiles.http(18244, 'POST', '/mcp', {}, '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}')
  t.assert_equal McpProfiles::SURFACE, McpProfiles.names(direct)
  { research => search_tools, desk => document_tools }.each do |token, tools|
    res = McpProfiles.request(1, 'tools/list', token: token)
    t.assert_equal [ok, 'application/json'], [res[:status], res[:fields]['content-type']]
    t.assert_equal tools, McpProfiles.names(res)
    t.assert_equal 'private', McpProfiles.json(res)['result']['cacheScope']
  end
end

t.assert('mcp tool profiles: list', 'the route decides the tools at /mcp/PROFILE, with a token for that endpoint') do
  { '/mcp/search' => search_tools, '/mcp/documents' => document_tools }.each do |path, tools|
    # a client that has no profile at /mcp
    token = McpProfiles.token('new-client', path)
    t.assert_equal tools, McpProfiles.names(McpProfiles.request('a', 'tools/list', token: token, path: path))
  end
end

t.assert('mcp tool profiles: list', 'the tools keep their definitions, and the result its other members') do
  definition = McpProfiles.tool('search', 'title' => "Suche \u00fcber \u6587\u66f8 \"a\"\n\\", 'description' => '</script>',
    'inputSchema' => { 'type' => 'object', 'properties' => { 'limit' => { 'type' => 'integer', 'default' => 0, 'maximum' => 9007199254740993 },
                                                          'ratio' => { 'type' => 'number', 'minimum' => 0.25, 'maximum' => 1.5 },
                                                          'any' => {}, 'none' => { 'enum' => [nil, true, false, [], ''] } } },
    'annotations' => { 'readOnlyHint' => true }, '_meta' => { 'example.com/x' => [1, [2, { 'a' => 'b' }]] })
  result = { 'resultType' => 'complete', 'tools' => [definition], 'ttlMs' => 0, '_meta' => { 'example.com/server' => 'documents' } }
  McpProfiles.with('lists' => JSON.generate('' => result)) do
    res = McpProfiles.request(2, 'tools/list', token: research)
    t.assert_equal({ 'jsonrpc' => '2.0', 'id' => 2, 'result' => result.merge('cacheScope' => 'private') }, McpProfiles.json(res))
  end
  # what a result needs, when the service leaves it out
  McpProfiles.with('lists' => JSON.generate('' => { 'tools' => [definition] })) do
    result = McpProfiles.json(McpProfiles.request(2, 'tools/list', token: research))['result']
    t.assert_equal({ 'resultType' => 'complete', 'ttlMs' => 0, 'cacheScope' => 'private', 'tools' => [definition] }, result)
  end
end

t.assert('mcp tool profiles: list', 'what the service gets: the request that the gateway read, with the token of the client') do
  McpProfiles.request('list-1', 'tools/list', { 'cursor' => '' }, token: research,
                      headers: { 'Origin' => 'https://app.example.com', 'X-Forwarded-Client' => 'a', 'Accept-Encoding' => 'gzip' })
  seen = JSON.parse(McpProfiles.value('request'))
  body = JSON.parse(seen['body'])
  t.assert_equal ['/mcp', 'POST'], seen.values_at('uri', 'method')
  t.assert_equal %w[id jsonrpc method params], body.keys.sort
  t.assert_equal ['2.0', 'list-1', 'tools/list', ''], [body['jsonrpc'], body['id'], body['method'], body['params']['cursor']]
  t.assert_equal '2026-07-28', body['params']['_meta']['io.modelcontextprotocol/protocolVersion']
  headers = seen['headers'].to_h { |name, value| [name.downcase, value] }
  t.assert_equal ["Bearer #{research}", 'https://app.example.com', 'application/json', 'application/json, text/event-stream', '2026-07-28', 'tools/list'],
                 headers.values_at('authorization', 'origin', 'content-type', 'accept', 'mcp-protocol-version', 'mcp-method')
  t.assert_equal [nil, nil], headers.values_at('x-forwarded-client', 'accept-encoding')
end

t.assert('mcp tool profiles: list', 'an answer in JSON or in an SSE stream, of a known length or chunked: the same list, in JSON') do
  request = '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
  { {} => ['application/json', nil], { 'chunked' => '1' } => ['application/json', 'chunked'],
    { 'sse' => '1' } => ['text/event-stream', nil], { 'sse' => '1', 'chunked' => '1' } => ['text/event-stream', 'chunked'] }.each do |answer, sent|
    McpProfiles.with(answer) do
      direct = McpProfiles.http(18244, 'POST', '/mcp', {}, request)
      t.assert_equal sent, direct[:fields].values_at('content-type', 'transfer-encoding')
      res = McpProfiles.request(3, 'tools/list', token: desk)
      t.assert_equal [ok, 'application/json'], [res[:status], res[:fields]['content-type']], answer.inspect
      t.assert_equal document_tools, McpProfiles.names(res), answer.inspect
    end
  end
end

t.assert('mcp tool profiles: list', 'each page is cut, and its cursor goes on, also of a page without a tool of the profile') do
  lists = { '' => McpProfiles.page(%w[write_note search], 'nextCursor' => 'two'),
            'two' => McpProfiles.page(%w[purge_documents], 'nextCursor' => 'three'),
            'three' => McpProfiles.page(%w[get_document fetch]) }
  McpProfiles.with('lists' => JSON.generate(lists)) do
    pages = [{}, { 'cursor' => 'two' }, { 'cursor' => 'three' }].map do |params|
      res = McpProfiles.request(5, 'tools/list', params, token: research)
      [McpProfiles.names(res), McpProfiles.json(res)['result']['nextCursor']]
    end
    t.assert_equal [[['search'], 'two'], [[], 'three'], [['fetch'], nil]], pages
    # the error of the service for its cursor
    res = McpProfiles.request(6, 'tools/list', { 'cursor' => 'four' }, token: research)
    t.assert_equal [ok, { 'jsonrpc' => '2.0', 'id' => 6, 'error' => { 'code' => -32602, 'message' => 'Invalid cursor' } }], [res[:status], McpProfiles.json(res)]
  end
end

t.assert('mcp tool profiles: calls', 'a tool of the profile reaches the service once, and its answer the client') do
  { 'search' => [research, '/mcp'], 'get_document' => [desk, '/mcp'],
    'fetch' => [McpProfiles.token('new-client', '/mcp/search'), '/mcp/search'] }.each do |tool, (token, path)|
    before = McpProfiles.count("tools/call #{tool}")
    res = McpProfiles.call(10, tool, token: token, path: path)
    t.assert_equal ok, res[:status]
    t.assert_equal({ 'jsonrpc' => '2.0', 'id' => 10, 'result' => { 'resultType' => 'complete', 'content' => [{ 'type' => 'text', 'text' => "#{tool} done" }] } },
                   McpProfiles.json(res))
    t.assert_equal before + 1, McpProfiles.count("tools/call #{tool}")
    t.assert_equal '/mcp', JSON.parse(McpProfiles.value('request'))['uri']
  end
end

t.assert('mcp tool profiles: calls', 'the SSE stream of a call goes on as it is') do
  McpProfiles.with('sse' => '1', 'chunked' => '1') do
    res = McpProfiles.call(11, 'list_versions', token: desk)
    t.assert_equal [ok, 'text/event-stream'], [res[:status], res[:fields]['content-type']]
    t.assert_equal 2, res[:body].scan(/^data: /).size
    t.assert_true res[:body].include?('notifications/progress'), res[:body]
  end
end

t.assert('mcp tool profiles: calls', 'a service that closes the connection: 502 and -31003 with Retry-After, for a call as for the list') do
  McpProfiles.with('close' => '1') do
    [McpProfiles.call(14, 'search', token: research), McpProfiles.request(14, 'tools/list', token: research)].each do |res|
      t.assert_equal ['HTTP/1.1 502 Bad Gateway', 'application/json', '5'], [res[:status], *res[:fields].values_at('content-type', 'retry-after')]
      t.assert_equal({ 'jsonrpc' => '2.0', 'id' => 14, 'error' => { 'code' => -31003, 'message' => 'The MCP service cannot be reached' } }, McpProfiles.json(res))
    end
  end
end

t.assert('mcp tool profiles: calls', 'a tool outside the profile: 403 and -31006, and nothing reaches the service') do
  outside = { 'search_documents' => [research, '/mcp'], 'search' => [desk, '/mcp'], 'purge_documents' => [desk, '/mcp'],
              'get_document' => [McpProfiles.token('desk-agent', '/mcp/search'), '/mcp/search'],
              # a tool that the service does not have, and names that are none
              'no_such_tool' => [research, '/mcp'], 'Search' => [research, '/mcp'] }
  outside.each do |tool, (token, path)|
    before = McpProfiles.count("tools/call #{tool}")
    res = McpProfiles.call(12, tool, token: token, path: path)
    t.assert_equal ['HTTP/1.1 403 Forbidden', 'application/json'], [res[:status], res[:fields]['content-type']]
    t.assert_equal({ 'jsonrpc' => '2.0', 'id' => 12, 'error' => { 'code' => -31006, 'message' => 'The tool is not allowed' } }, McpProfiles.json(res))
    t.assert_equal before, McpProfiles.count("tools/call #{tool}")
  end
end

t.assert('mcp tool profiles: calls', 'a header that names another tool than the body: 400 and -32020') do
  before = McpProfiles.count('tools/call purge_documents')
  res = McpProfiles.request(13, 'tools/call', { 'name' => 'purge_documents' }, token: research, headers: { 'Mcp-Name' => 'search' })
  t.assert_equal ['HTTP/1.1 400 Bad Request', -32020], [res[:status], McpProfiles.json(res)['error']['code']]
  t.assert_equal before, McpProfiles.count('tools/call purge_documents')
end

t.assert('mcp tool profiles: profile', 'no profile for the client: 403; no profile of the route: 404; nothing reaches the service') do
  before = [McpProfiles.count('tools/list'), McpProfiles.count('tools/call search')]
  [McpProfiles.token('new-client'), McpProfiles.token(nil), McpProfiles.token(%w[research-app])].each do |token|
    [McpProfiles.request(20, 'tools/list', token: token), McpProfiles.call(20, 'search', token: token)].each do |res|
      t.assert_equal 'HTTP/1.1 403 Forbidden', res[:status]
      t.assert_equal({ 'jsonrpc' => '2.0', 'id' => 20, 'error' => { 'code' => -31006, 'message' => 'The client has no tool profile' } }, McpProfiles.json(res))
    end
  end
  %w[/mcp/ /mcp/admin /mcp/search/ /mcp/Search /mcp/search/x].each do |path|
    [McpProfiles.request(21, 'tools/list', token: research, path: path), McpProfiles.call(21, 'search', token: research, path: path)].each do |res|
      t.assert_equal 'HTTP/1.1 404 Not Found', res[:status], path
      t.assert_equal({ 'jsonrpc' => '2.0', 'id' => 21, 'error' => { 'code' => -31006, 'message' => 'There is no such tool profile' } }, McpProfiles.json(res), path)
    end
  end
  t.assert_equal before, [McpProfiles.count('tools/list'), McpProfiles.count('tools/call search')]
end

t.assert('mcp tool profiles: profile', 'without a token, or with one that is not for the endpoint: 401 with the metadata of the endpoint') do
  before = McpProfiles.count('tools/list')
  other_key = SignatureTokens::Key.new('P-256', 'key-1')
  requests = {
    'none' => ['/mcp', nil],
    'route' => ['/mcp/documents', McpProfiles.token('desk-agent', '/mcp/search')],
    'endpoint' => ['/mcp/documents', desk],
    'other endpoint' => ['/mcp', McpProfiles.token('research-app', '/mcp/search')],
    'signature' => ['/mcp', McpProfiles.token('research-app', '/mcp', {}, other_key)],
    'expired' => ['/mcp', McpProfiles.token('research-app', '/mcp', { 'exp' => Time.now.to_i - 120 })],
    'issuer' => ['/mcp', McpProfiles.token('research-app', '/mcp', { 'iss' => 'https://other.example.com' })],
    # for example the ID token of the same issuer
    'type' => ['/mcp', McpProfiles.token('research-app', header: { 'typ' => 'JWT' })],
    'no type' => ['/mcp', McpProfiles.token('research-app', header: {})],
  }
  requests.each do |reason, (path, token)|
    res = McpProfiles.request(22, 'tools/list', token: token, path: path)
    t.assert_equal ['HTTP/1.1 401 Unauthorized', -31004], [res[:status], McpProfiles.json(res)['error']['code']], reason
    challenge = "Bearer resource_metadata=\"http://127.0.0.1:18245/.well-known/oauth-protected-resource#{path}\""
    challenge += ', error="invalid_token"' if token
    t.assert_equal challenge, res[:fields]['www-authenticate'], reason
  end
  t.assert_equal before, McpProfiles.count('tools/list')
end

t.assert('mcp tool profiles: profile', 'the protected resource metadata names the endpoint, for the endpoints only') do
  %w[/mcp /mcp/search /mcp/documents].each do |path|
    res = McpProfiles.http(18245, 'GET', "/.well-known/oauth-protected-resource#{path}")
    t.assert_equal [ok, "http://127.0.0.1:18245#{path}"], [res[:status], McpProfiles.json(res)['resource']]
  end
  %w[/mcp/admin /mcp/ /mcp/search/x].each do |path|
    t.assert_equal 'HTTP/1.1 404 Not Found', McpProfiles.http(18245, 'GET', "/.well-known/oauth-protected-resource#{path}")[:status]
  end
end

t.assert('mcp tool profiles: methods', 'the gateway answers server/discover itself, without the instructions of the service') do
  before = McpProfiles.count('server/discover')
  res = McpProfiles.request(30, 'server/discover', token: research)
  t.assert_equal ok, res[:status]
  t.assert_equal({ 'jsonrpc' => '2.0', 'id' => 30,
                   'result' => { 'resultType' => 'complete', 'supportedVersions' => ['2026-07-28'], 'capabilities' => { 'tools' => {} },
                                 'ttlMs' => 3600000, 'cacheScope' => 'public',
                                 '_meta' => { 'io.modelcontextprotocol/serverInfo' => { 'name' => 'documents', 'version' => '1.0.0' } } } }, McpProfiles.json(res))
  t.assert_equal before, McpProfiles.count('server/discover')
end

t.assert('mcp tool profiles: methods', 'another method: 404 and -32601; the location of the list: 404') do
  before = McpProfiles.value('request')
  %w[resources/list prompts/list subscriptions/listen tools/other].each do |method|
    res = McpProfiles.request(31, method, token: desk)
    t.assert_equal ['HTTP/1.1 404 Not Found', { 'jsonrpc' => '2.0', 'id' => 31, 'error' => { 'code' => -32601, 'message' => 'Method not found' } }],
                   [res[:status], McpProfiles.json(res)]
  end
  t.assert_equal 'HTTP/1.1 404 Not Found', McpProfiles.request(32, 'tools/list', token: desk, path: '/_tools')[:status]
  t.assert_equal before, McpProfiles.value('request')
end

t.assert('mcp tool profiles: methods', 'another HTTP method than POST: 405, also with a JSON-RPC request in its body') do
  before = McpProfiles.value('request')
  %w[/mcp /mcp/search].each do |path|
    token = McpProfiles.token('research-app', path)
    responses = %w[GET DELETE PUT].map { |verb| McpProfiles.request(35, 'tools/list', token: token, path: path, verb: verb) }
    responses += %w[GET DELETE].map { |verb| McpProfiles.http(18245, verb, path, { 'Accept' => 'text/event-stream', 'Authorization' => "Bearer #{token}" }) }
    responses.each do |res|
      t.assert_equal ['HTTP/1.1 405 Not Allowed', 'POST'], [res[:status], res[:fields]['allow']]
      t.assert_equal({ 'jsonrpc' => '2.0', 'error' => { 'code' => -32600, 'message' => 'The endpoint takes POST only' } }, McpProfiles.json(res))
    end
  end
  t.assert_equal before, McpProfiles.value('request')
end

t.assert('mcp tool profiles: methods', 'a request without an id, or with null: 400 and -32600') do
  before = McpProfiles.value('request')
  [:none, nil].each do |id|
    ['tools/list', 'server/discover', 'notifications/cancelled'].map { |method| McpProfiles.request(0, method, token: research, message: { 'id' => id }) }
                                                                .push(McpProfiles.call(0, 'search', token: research, message: { 'id' => id })).each do |res|
      t.assert_equal ['HTTP/1.1 400 Bad Request', { 'jsonrpc' => '2.0', 'error' => { 'code' => -32600, 'message' => 'The request has no id' } }],
                     [res[:status], McpProfiles.json(res)]
    end
  end
  # an id that is false, 0 or empty is one of a wrong type, or an id
  res = McpProfiles.request(0, 'tools/list', token: research, message: { 'id' => false })
  t.assert_equal ['HTTP/1.1 400 Bad Request', -32600], [res[:status], McpProfiles.json(res)['error']['code']]
  t.assert_equal before, McpProfiles.value('request')
  [0, ''].each { |id| t.assert_equal id, McpProfiles.json(McpProfiles.request(id, 'tools/list', token: research))['id'] }
end

t.assert('mcp tool profiles: methods', 'a web page of another origin: 403, whatever the gateway would answer') do
  before = McpProfiles.value('request')
  # another scheme, a port and a longer name are other origins, "null" is that
  # of a file, and two fields name none
  origins = ['https://evil.example', 'http://app.example.com', 'https://app.example.com:8443', 'https://app.example.com.evil.example', 'null',
             ['https://app.example.com', 'https://evil.example']]
  origins.each do |origin|
    headers = { 'Origin' => origin }
    [McpProfiles.request(36, 'server/discover', token: research, headers: headers), McpProfiles.request(36, 'tools/list', token: research, headers: headers),
     McpProfiles.call(36, 'search', token: research, headers: headers), McpProfiles.request(36, 'tools/list', token: research, path: '/mcp/admin', headers: headers),
     McpProfiles.http(18245, 'GET', '/mcp', headers)].each do |res|
      t.assert_equal ['HTTP/1.1 403 Forbidden', { 'jsonrpc' => '2.0', 'error' => { 'code' => -32600, 'message' => 'The origin is not allowed' } }],
                     [res[:status], McpProfiles.json(res)], origin.inspect
    end
  end
  t.assert_equal before, McpProfiles.value('request')
  res = McpProfiles.request(37, 'server/discover', token: research, headers: { 'Origin' => 'https://app.example.com' })
  t.assert_equal ok, res[:status]
end

t.assert('mcp tool profiles: methods', 'tools/list with a control character in a header that goes on to the service: 400') do
  before = McpProfiles.value('request')
  json = 'application/json'
  [{ 'Accept' => "#{json}\x01" }, { 'Accept' => "\x1f#{json}" }, { 'Accept' => "#{json}\x7f, text/event-stream" }, { 'Accept' => [json, "text/event-stream;\x02"] },
   { 'Content-Type' => "#{json}; a=\x01" }].each do |headers|
    message = "Invalid Request: the value of the header \"#{headers.keys[0]}\" holds a control character"
    res = McpProfiles.request(38, 'tools/list', token: research, headers: headers)
    t.assert_equal ['HTTP/1.1 400 Bad Request', { 'jsonrpc' => '2.0', 'id' => 38, 'error' => { 'code' => -32600, 'message' => message } }],
                   [res[:status], McpProfiles.json(res)], headers.inspect
  end
  # no origin of the rules has one
  res = McpProfiles.request(38, 'tools/list', token: research, headers: { 'Origin' => "https://app.example.com\x01" })
  t.assert_equal 'HTTP/1.1 403 Forbidden', res[:status]
  t.assert_equal before, McpProfiles.value('request')
  # a tab is white space, and a field may come twice
  [{ 'Accept' => "#{json},\ttext/event-stream" }, { 'Accept' => [json, 'text/event-stream'] }].each do |headers|
    t.assert_equal search_tools, McpProfiles.names(McpProfiles.request(39, 'tools/list', token: research, headers: headers)), headers.inspect
  end
end

# The gateway writes the _meta and the cursor again for the service.
t.assert('mcp tool profiles: methods', 'tools/list with a value that the gateway cannot write again: 400 and -32700') do
  before = McpProfiles.value('request')
  version = '"io.modelcontextprotocol/protocolVersion":"2026-07-28"'
  fields = { 'Content-Type' => 'application/json', 'Accept' => 'application/json', 'Authorization' => "Bearer #{research}",
             'MCP-Protocol-Version' => '2026-07-28', 'Mcp-Method' => 'tools/list' }
  list = ->(params) { McpProfiles.http(18245, 'POST', '/mcp', fields, "{\"jsonrpc\":\"2.0\",\"id\":44,\"method\":\"tools/list\",\"params\":{#{params}}}") }
  # a number that a Float cannot hold, half of a surrogate pair, and a name
  # that comes twice
  ["\"_meta\":{#{version},\"x\":1e400}", "\"_meta\":{#{version},\"x\":[-1e400]}", "\"_meta\":{#{version},\"x\":\"\\ud800\"}",
   "\"_meta\":{#{version},\"x\":1,\"x\":2}", "\"_meta\":{#{version}},\"cursor\":1e400", "\"_meta\":{#{version}},\"cursor\":{\"x\":[1e400]}"].each do |params|
    res = list.call(params)
    t.assert_equal ['HTTP/1.1 400 Bad Request', { 'jsonrpc' => '2.0', 'id' => 44, 'error' => { 'code' => -32700, 'message' => 'Parse error' } }],
                   [res[:status], McpProfiles.json(res)], params
  end
  t.assert_equal before, McpProfiles.value('request')
  # the largest Float, a whole surrogate pair, and a name that comes in two objects
  res = list.call("\"_meta\":{#{version},\"x\":[1.7976931348623157e308,\"\\ud83d\\ude00\",{\"x\":1}]}")
  t.assert_equal search_tools, McpProfiles.names(res)
end

t.assert('mcp tool profiles: methods', 'a client of an earlier revision of MCP: 400, and nothing reaches the service') do
  before = McpProfiles.value('request')
  fields = { 'Content-Type' => 'application/json', 'Authorization' => "Bearer #{research}" }
  res = McpProfiles.http(18245, 'POST', '/mcp', fields.merge('MCP-Protocol-Version' => '2025-11-25'), '{"jsonrpc":"2.0","id":33,"method":"tools/list"}')
  t.assert_equal ['HTTP/1.1 400 Bad Request', { 'code' => -32022, 'message' => 'Unsupported protocol version',
                                                'data' => { 'supported' => ['2026-07-28'], 'requested' => '2025-11-25' } }],
                 [res[:status], McpProfiles.json(res)['error']]
  # its first request names no revision in a header
  res = McpProfiles.http(18245, 'POST', '/mcp', fields, '{"jsonrpc":"2.0","id":34,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}')
  t.assert_equal ['HTTP/1.1 400 Bad Request', -32020], [res[:status], McpProfiles.json(res)['error']['code']]
  t.assert_equal before, McpProfiles.value('request')
end

# An answer that the gateway cannot read shows no tool: the names of the
# service are not in the response.
t.assert('mcp tool profiles: unreadable', 'an answer that is no list of tools: 502 and -31003, without a word of it') do
  list = JSON.generate('jsonrpc' => '2.0', 'id' => 'ID', 'result' => McpProfiles.page(McpProfiles::SURFACE))
  event = "data: #{list}\n\n"
  {
    'cut JSON' => { 'raw' => list[0, list.size - 20] },
    'no JSON' => { 'raw' => '<html>purge_documents</html>', 'raw_type' => 'text/html' },
    'an Array' => { 'raw' => "[#{list}]" },
    'another id' => { 'raw' => list.sub('"ID"', '"other"') },
    'no id' => { 'raw' => list.sub('"id":"ID",', '') },
    'no tools' => { 'raw' => '{"jsonrpc":"2.0","id":"ID","result":{"resultType":"complete","note":"purge_documents"}}' },
    'tools that are an object' => { 'raw' => '{"jsonrpc":"2.0","id":"ID","result":{"tools":{"name":"purge_documents"}}}' },
    'no result' => { 'raw' => '{"jsonrpc":"2.0","id":"ID"}' },
    'an error that is none' => { 'raw' => '{"jsonrpc":"2.0","id":"ID","error":"purge_documents"}' },
    'another status' => { 'raw' => list, 'raw_status' => '500' },
    'a refusal without a JSON-RPC error' => { 'raw' => 'purge_documents', 'raw_type' => 'text/plain', 'raw_status' => '400' },
    'compressed' => { 'raw' => Zlib.gzip(list), 'raw_headers' => '{"Content-Encoding":"gzip"}' },
    'SSE without the response' => { 'raw' => event.sub('"result"', '"params"'), 'raw_type' => 'text/event-stream' },
    'SSE with a cut response' => { 'raw' => event[0, event.size - 20], 'raw_type' => 'text/event-stream' },
  }.each do |what, answer|
    McpProfiles.with(answer) do
      res = McpProfiles.request(40, 'tools/list', token: research)
      t.assert_equal 'HTTP/1.1 502 Bad Gateway', res[:status], what
      t.assert_equal({ 'jsonrpc' => '2.0', 'id' => 40, 'error' => unreadable }, McpProfiles.json(res), what)
      t.assert_false res[:raw].include?('purge_documents'), what
    end
  end
end

t.assert('mcp tool profiles: unreadable', 'an entry that is no tool is left out') do
  tools = [nil, 'search', 1, ['search'], {}, { 'name' => nil }, { 'name' => ['search'] }, { 'Name' => 'search' }, McpProfiles.tool('fetch')]
  McpProfiles.with('lists' => JSON.generate('' => { 'resultType' => 'complete', 'tools' => tools })) do
    t.assert_equal [McpProfiles.tool('fetch')], McpProfiles.json(McpProfiles.request(41, 'tools/list', token: research))['result']['tools']
  end
end

t.assert('mcp tool profiles: refused by the service', 'a JSON-RPC error goes on with its status and its challenge') do
  McpProfiles.with('raw' => '{"jsonrpc":"2.0","id":"ID","error":{"code":-32001,"message":"No access","data":{"a":1}}}', 'raw_status' => '401',
                   'raw_headers' => '{"WWW-Authenticate":"Bearer error=\\"invalid_token\\""}') do
    res = McpProfiles.request(42, 'tools/list', token: research)
    t.assert_equal ['HTTP/1.1 401 Unauthorized', 'Bearer error="invalid_token"', nil],
                   [res[:status], *res[:fields].values_at('www-authenticate', 'retry-after')]
    t.assert_equal({ 'jsonrpc' => '2.0', 'id' => 42, 'error' => { 'code' => -32001, 'message' => 'No access', 'data' => { 'a' => 1 } } }, McpProfiles.json(res))
  end
end

# The answers of the bearer checks of three SDKs of MCP, whose bodies are no
# JSON-RPC errors: an OAuth error object with the header name in lower case
# (Python) or not (TypeScript), and a line of text (Go). The list gets the
# status and the challenge that a call gets.
t.assert('mcp tool profiles: refused by the service', 'a 401 or 403 with another body goes on with its challenge, and without the body') do
  metadata = 'resource_metadata="http://127.0.0.1:18245/.well-known/oauth-protected-resource/mcp"'
  scope = 'Bearer error="insufficient_scope", error_description="Required scope: docs:read", scope="docs:read"'
  [
    ['401 Unauthorized', 'application/json', '{"error": "invalid_token", "error_description": "Authentication required"}',
     { 'www-authenticate' => "Bearer error=\"invalid_token\", error_description=\"Authentication required\", #{metadata}" }],
    ['403 Forbidden', 'application/json', '{"error":"insufficient_scope","error_description":"Required scope: docs:read"}', { 'WWW-Authenticate' => scope }],
    ['401 Unauthorized', 'text/plain; charset=utf-8', "token expired\n", { 'Www-Authenticate' => "Bearer #{metadata}, error=\"invalid_token\"" }],
    # a JSON-RPC error that names no request, and a refusal without a challenge
    ['401 Unauthorized', 'application/json', '{"jsonrpc":"2.0","error":{"code":-32001,"message":"Unauthorized"},"id":null}', { 'WWW-Authenticate' => 'Bearer' }],
    ['403 Forbidden', 'text/plain', 'Invalid Origin header', {}],
  ].each do |status, type, body, headers|
    McpProfiles.with('raw' => body, 'raw_type' => type, 'raw_status' => status[0, 3], 'raw_headers' => JSON.generate(headers)) do
      list = McpProfiles.request(47, 'tools/list', token: research)
      call = McpProfiles.call(47, 'search', token: research)
      [list, call].each { |res| t.assert_equal ["HTTP/1.1 #{status}", headers.values[0]], [res[:status], res[:fields]['www-authenticate']], body }
      t.assert_equal body, call[:body]
      t.assert_equal 'application/json', list[:fields]['content-type']
      t.assert_equal({ 'jsonrpc' => '2.0', 'id' => 47, 'error' => { 'code' => -31004, 'message' => 'The MCP service refused the request' } }, McpProfiles.json(list), body)
    end
  end
end

# A service that takes more than one kind of credentials names each of them in a
# header of its own (RFC 9110, section 11.6.1).
t.assert('mcp tool profiles: refused by the service', 'two challenges go on as two headers') do
  challenges = ['Bearer error="invalid_token"', 'Basic realm="documents"']
  ['{"jsonrpc":"2.0","id":"ID","error":{"code":-32001,"message":"No access"}}', 'No access'].each do |body|
    McpProfiles.with('raw' => body, 'raw_status' => '401', 'raw_headers' => JSON.generate('WWW-Authenticate' => challenges)) do
      [McpProfiles.request(48, 'tools/list', token: research), McpProfiles.call(48, 'search', token: research)].each do |res|
        t.assert_equal 'HTTP/1.1 401 Unauthorized', res[:status], body
        t.assert_equal challenges, res[:raw].split("\r\n\r\n", 2)[0].scan(/^www-authenticate: (.*?)\r?$/i).flatten, body
      end
    end
  end
end

t.assert('mcp tool profiles: unreadable', 'a list of 200 KB is cut; one above subrequest_output_buffer_size ends the request without a response') do
  padded = lambda do |cursor, size|
    tools = [McpProfiles.tool('purge_documents', 'description' => 'x' * size), McpProfiles.tool('search')]
    JSON.generate(cursor => { 'resultType' => 'complete', 'tools' => tools, 'ttlMs' => 60000, 'cacheScope' => 'public' })
  end
  McpProfiles.with('lists' => padded.call('large', 200_000)) do
    before = McpProfiles.count('tools/list')
    2.times { t.assert_equal ['search'], McpProfiles.names(McpProfiles.request(43, 'tools/list', { 'cursor' => 'large' }, token: research)) }
    t.assert_equal before + 1, McpProfiles.count('tools/list'), 'the second answer comes from the cache'
  end
  McpProfiles.with('lists' => padded.call('larger', 300_000)) do
    t.assert_equal '', McpProfiles.request(44, 'tools/list', { 'cursor' => 'larger' }, token: research)[:raw]
  end
  # the gateway goes on
  t.assert_equal search_tools, McpProfiles.names(McpProfiles.request(45, 'tools/list', token: research))
end

t.assert('mcp tool profiles: unreadable', 'a service that is down or slow: its status and -31003 with Retry-After') do
  { { 'raw' => '<html></html>', 'raw_type' => 'text/html', 'raw_status' => '502' } => ['502 Bad Gateway', 'The MCP service cannot be reached'],
    { 'raw' => 'purge_documents', 'raw_status' => '503' } => ['503 Service Temporarily Unavailable', 'The MCP service is not available'],
    { 'sleep' => '6000' } => ['504 Gateway Time-out', 'The MCP service did not answer in time'] }.each do |answer, (status, message)|
    McpProfiles.with(answer) do
      res = McpProfiles.request(46, 'tools/list', token: research)
      t.assert_equal ["HTTP/1.1 #{status}", '5'], [res[:status], res[:fields]['retry-after']]
      t.assert_equal({ 'jsonrpc' => '2.0', 'id' => 46, 'error' => { 'code' => -31003, 'message' => message } }, McpProfiles.json(res))
    end
  end
end

# The copies of 124-mcp-tool-profiles-copies.conf, which run the script of the
# original in the same worker. The profile "search" has other tools in each.
t.assert('mcp tool profiles: copies', 'a server and a location that copy the gateway keep their own profiles, clients and tokens') do
  copy = { port: 18246 }
  gateways = {
    'the original' => [{ token: research }, search_tools, '/mcp'],
    'the server' => [{ token: McpProfiles.token('research-app', **copy), **copy }, %w[write_note], '/mcp'],
    'the location' => [{ token: McpProfiles.token('research-app', '/notes', **copy), path: '/notes', **copy }, %w[search write_note], '/notes'],
    'a route of the location' => [{ token: McpProfiles.token('new-client', '/notes/search', **copy), path: '/notes/search', **copy }, %w[search], '/notes'],
  }
  # each after each of the others, so that no order of the first requests counts
  (gateways.to_a + gateways.to_a.reverse).each do |name, (to, tools, service)|
    t.assert_equal tools, McpProfiles.names(McpProfiles.request(60, 'tools/list', **to)), name
    %w[search fetch write_note get_document].each do |tool|
      before = McpProfiles.count("tools/call #{tool}")
      res = McpProfiles.call(61, tool, **to)
      allowed = tools.include?(tool)
      t.assert_equal allowed ? ok : 'HTTP/1.1 403 Forbidden', res[:status], "#{name}: #{tool}"
      t.assert_equal before + (allowed ? 1 : 0), McpProfiles.count("tools/call #{tool}"), "#{name}: #{tool}"
      t.assert_equal service, JSON.parse(McpProfiles.value('request'))['uri'], "#{name}: #{tool}" if allowed
    end
  end
  # the client desk-agent has a profile in two of them, and a token of one
  # gateway is none at another
  t.assert_equal 'HTTP/1.1 403 Forbidden', McpProfiles.request(62, 'tools/list', token: McpProfiles.token('desk-agent', **copy), **copy)[:status]
  gateways.each do |name, (to, _, _)|
    gateways.each do |other, (from, _, _)|
      next if name == other

      res = McpProfiles.request(63, 'tools/list', **to.merge(token: from[:token]))
      t.assert_equal 'HTTP/1.1 401 Unauthorized', res[:status], "the token of #{other} at #{name}"
      t.assert_true res[:fields]['www-authenticate'].include?("//127.0.0.1:#{to[:port] || 18245}/.well-known/oauth-protected-resource#{to[:path] || '/mcp'}\""), name
    end
  end
end

t.assert('mcp tool profiles: copies', 'the cached lists of two services stay apart, and so do the answers to server/discover') do
  copy = { port: 18246 }
  page = lambda { |description| JSON.generate('copies' => { 'resultType' => 'complete', 'ttlMs' => 60000, 'cacheScope' => 'public', 'tools' => [McpProfiles.tool('search', 'description' => description)] }) }
  McpProfiles.with('lists' => page.call('documents'), 'lists /notes' => page.call('notes')) do
    before = McpProfiles.count('tools/list')
    2.times do
      { 'documents' => { token: research }, 'notes' => { token: McpProfiles.token('research-app', '/notes', **copy), path: '/notes', **copy } }.each do |service, to|
        res = McpProfiles.request(64, 'tools/list', { 'cursor' => 'copies' }, **to)
        t.assert_equal [service], McpProfiles.json(res)['result']['tools'].map { |tool| tool['description'] }
      end
    end
    t.assert_equal before + 2, McpProfiles.count('tools/list')
  end
  servers = [{ token: research }, { token: McpProfiles.token('research-app', **copy), **copy }, { token: McpProfiles.token('research-app', '/notes', **copy), path: '/notes', **copy }]
            .map { |to| McpProfiles.json(McpProfiles.request(65, 'server/discover', **to))['result']['_meta']['io.modelcontextprotocol/serverInfo']['name'] }
  t.assert_equal %w[documents documents-copy notes], servers
end

t.assert('mcp tool profiles: copies', 'nginx does not start with a copy that keeps the URLs of the original') do
  conf = File.read(File.join(ENV['NGINX_INSTALL_DIR'], 'conf', 'conf.d', '122-mcp-tool-profiles.conf'))
  at = conf.index(/^server \{/)
  # the server on another port, first with the URLs of the original in its
  # rules, then with its own
  kept = conf[at..-1].sub('listen 127.0.0.1:18245;', 'listen 127.0.0.1:18246;')
  out = nginx_t("http {\n#{conf}\n#{kept}\n}")
  t.assert_true out.include?('http://127.0.0.1:18245/mcp has rules already'), out
  t.assert_true out.include?('test failed'), out
  out = nginx_t("http {\n#{conf}\n#{kept.gsub('http://127.0.0.1:18245', 'http://127.0.0.1:18246')}\n}")
  t.assert_true out.include?('test is successful'), out
end

# The cache of the whole list: ttlMs and cacheScope of the service decide.
t.assert('mcp tool profiles: cache', 'a public list is asked for once, and cut for each client') do
  lists = { '' => McpProfiles.page(%w[search get_document], 'ttlMs' => 60000, 'cacheScope' => 'public', 'nextCursor' => 'public-2'),
            'public-2' => McpProfiles.page(%w[list_versions fetch], 'ttlMs' => 60000, 'cacheScope' => 'public') }
  McpProfiles.with('lists' => JSON.generate(lists)) do
    before = McpProfiles.count('tools/list')
    { research => [['search'], ['fetch']], desk => [['get_document'], ['list_versions']] }.each do |token, tools|
      2.times do |n|
        first = McpProfiles.request("first-#{n}", 'tools/list', token: token)
        second = McpProfiles.request("second-#{n}", 'tools/list', { 'cursor' => 'public-2' }, token: token)
        t.assert_equal tools, [McpProfiles.names(first), McpProfiles.names(second)]
        t.assert_equal ["first-#{n}", 'public-2'], [McpProfiles.json(first)['id'], McpProfiles.json(first)['result']['nextCursor']]
        # the answer of the gateway is for this client only
        result = McpProfiles.json(first)['result']
        t.assert_equal 'private', result['cacheScope']
        t.assert_true (1..60000).cover?(result['ttlMs']), result['ttlMs'].inspect
      end
    end
    t.assert_equal before + 2, McpProfiles.count('tools/list')
  end
end

t.assert('mcp tool profiles: cache', 'a private list is kept for its token alone; a list without ttlMs is not kept') do
  other = McpProfiles.token('research-app', '/mcp', { 'sub' => 'user-2' })
  { 'private' => 3, nil => 4 }.each do |scope, requests|
    list = McpProfiles.page(%w[search get_document], scope ? { 'ttlMs' => 60000, 'cacheScope' => scope } : {})
    McpProfiles.with('lists' => JSON.generate("cursor-#{scope}" => list)) do
      before = McpProfiles.count('tools/list')
      [research, other, research, desk].each do |token|
        res = McpProfiles.request(50, 'tools/list', { 'cursor' => "cursor-#{scope}" }, token: token)
        t.assert_equal [token == desk ? 'get_document' : 'search'], McpProfiles.names(res)
        t.assert_equal 'private', McpProfiles.json(res)['result']['cacheScope']
      end
      t.assert_equal before + requests, McpProfiles.count('tools/list')
    end
  end
end

t.report

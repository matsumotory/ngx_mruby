# An example of an AI gateway whose rules are the tables of one Ruby file,
# test/html/home_gateway.rb: the routes of the models, the token limit of the
# keys and the MCP tools of the clients. The case checks what each table decides,
# and what a changed line does to the next request. Config:
# test/conf/conf.d/165-home-gateway.conf (the gateway on port 18247). This
# process sends the requests, and stands in for what is behind the gateway: two
# model APIs (test/soak/mock_llm.rb on 12372 and 12373) and an MCP server
# (18248).
#
# nginx runs the copy of the script that test.sh installed. The case makes the
# keys of the clients when it runs, writes their SHA-256 into that copy, changes
# lines of it between two requests, and puts the copy of test.sh back at its
# end. It never makes nginx read its configuration again.

require 'digest'
require 'json'
require 'securerandom'
require 'socket'
require suite_path('test/soak/mock_llm.rb')
require suite_path('test/soak/http_client.rb')

t = SimpleTest.new "ngx_mruby test: an AI gateway with its rules in one Ruby file"

module HomeGateway
  TIMEOUT = Integer(ENV['NGINX_HEATTIME'] || 60) # seconds without a byte
  SCRIPT = html_path('home_gateway.rb')
  SOURCE = File.read(SCRIPT)

  # The keys. A name starts with the client of the key, and each key has a count
  # of its own.
  KEYS = ['reader', 'writer', 'reader: other', 'reader: limit 0', 'reader: one piece', 'reader: left early', 'reader: error']
         .to_h { |name| [name, SecureRandom.hex(32)] }.freeze

  # The stand-in of the MCP server, with three tools for its clients and one for
  # its operators. It keeps the head and the JSON of each request that reaches it.
  class Server
    TOOLS = %w[search fetch write purge].freeze
    attr_reader :requests

    def initialize(port)
      @requests = []
      @type = 'application/json'
      @text = '%s'
      @listener = TCPServer.new('127.0.0.1', port)
      @thread = Thread.new { loop { serve(@listener.accept) } }
    end

    def stop
      @thread.kill
      @listener.close
    end

    # The tool of each call that has reached the server.
    def calls
      @requests.map { |_, request| request['params']['name'] }.compact
    end

    # Answers with this type and text for the block, with the JSON in place of
    # %s.
    def answering(type, text)
      before = [@type, @text]
      @type, @text = type, text
      yield
    ensure
      @type, @text = before
    end

    private

    def serve(socket)
      head = socket.gets("\r\n\r\n").to_s
      request = JSON.parse(socket.read(head[/^content-length: *(\d+)/i, 1].to_i))
      @requests << [head, request]
      text = @text.sub('%s') { JSON.generate('jsonrpc' => '2.0', 'id' => request['id'], 'result' => result(request)) }
      socket.write("HTTP/1.1 200 OK\r\nContent-Type: #{@type}\r\nContent-Length: #{text.bytesize}\r\nConnection: close\r\n\r\n#{text}")
    ensure
      socket.close
    end

    def result(request)
      case request['method']
      when 'tools/list'
        { 'resultType' => 'complete', 'ttlMs' => 60_000, 'cacheScope' => 'public',
          'tools' => TOOLS.map { |name| { 'name' => name, 'inputSchema' => { 'type' => 'object' } } } }
      when 'tools/call'
        { 'resultType' => 'complete', 'content' => [{ 'type' => 'text', 'text' => "#{request['params']['name']} done" }] }
      else
        { 'resultType' => 'complete', 'supportedVersions' => ['2026-07-28'], 'capabilities' => { 'tools' => {} },
          'ttlMs' => 60_000, 'cacheScope' => 'public' }
      end
    end
  end

  module_function

  # The script of test.sh with the SHA-256 of each key in place of the
  # placeholder of its client, and with changed lines: line => its new text.
  def script(changes = {})
    text = %w[reader writer].reduce(SOURCE) do |source, client|
      digests = KEYS.select { |name, _| name.start_with?(client) }.values.map { |key| Digest::SHA256.hexdigest(key) }
      source.sub(/^.*<SHA-256 of the key of #{client}>.*\n/) { |line| digests.map { |digest| line.sub(/<[^>]*>/, digest) }.join }
    end
    changes.reduce(text) do |source, (line, changed)|
      raise "the script does not have the line #{line} once" unless source.lines.count { |l| l.strip.chomp(',') == line } == 1

      source.sub(line) { changed }
    end
  end

  # Puts text in place of the script that nginx runs, for the block when there
  # is one. The rename is one step: a request reads the whole old file or the
  # whole new one.
  def install(text)
    File.write("#{SCRIPT}.new", text)
    File.rename("#{SCRIPT}.new", SCRIPT)
    return unless block_given?

    begin
      yield
    ensure
      install(script)
    end
  end

  def connect
    Client.new(18247, io_timeout: TIMEOUT)
  end

  # The header fields and the body of a request for model whose answer uses
  # input and output tokens: the stand-in counts a token for four bytes of the
  # body, and one for each of the text events that x-mock-events asks for.
  def question(name, model, input, output, stream: true)
    [{ 'Content-Type' => 'application/json', 'Authorization' => "Bearer #{KEYS.fetch(name, name)}", 'x-mock-events' => output.to_s },
     MockLLM.request_body(input * 4, model: model, stream: stream, api: :responses)]
  end

  # Sends it, and returns the status, the port of the model API that answered
  # (nil when the gateway did) and the input and output tokens of the answer.
  def ask(name, model, input, output, stream: true, headers: {}, body: nil)
    fields, text = question(name, model, input, output, stream: stream)
    client = connect
    status, got, answer, = client.request('POST', '/v1/responses', fields.merge(headers), body || text, close: true)
    [status, got['x-mock-port'], tokens(answer)]
  ensure
    client&.close
  end

  def tokens(answer)
    last = answer[/^event: response\.completed\ndata: (.*)\n\n\z/, 1]
    usage = last ? JSON.parse(last)['response']['usage'] : (JSON.parse(answer) rescue {})['usage']
    usage&.values_at('input_tokens', 'output_tokens')
  end

  # The status of a request of the key with each limit in place of 200. A key
  # that n refuses and n + 1 lets pass has used n tokens, and the answer to the
  # request that passes adds 50.
  def with_limits(name, *limits)
    limits.map do |limit|
      install(script('"tokens" => 200' => "\"tokens\" => #{limit}")) { ask(name, 'model-a', 30, 20)[0] }
    end
  end

  # A JSON-RPC request of MCP revision 2026-07-28. Returns the status and the
  # answer.
  def mcp(name, method, params = {}, headers = {})
    params = params.merge('_meta' => { 'io.modelcontextprotocol/protocolVersion' => '2026-07-28',
                                       'io.modelcontextprotocol/clientInfo' => { 'name' => 'example-agent', 'version' => '1.0.0' },
                                       'io.modelcontextprotocol/clientCapabilities' => {} })
    fields = { 'Content-Type' => 'application/json', 'Accept' => 'application/json, text/event-stream',
               'Authorization' => "Bearer #{KEYS.fetch(name, name)}", 'MCP-Protocol-Version' => '2026-07-28',
               'Mcp-Method' => method, 'Mcp-Name' => params['name'] }.merge(headers).compact
    body = JSON.generate('jsonrpc' => '2.0', 'id' => 1, 'method' => method, 'params' => params)
    client = connect
    status, _, answer, = client.request('POST', '/mcp', fields, body, close: true)
    [status, (JSON.parse(answer) rescue answer)]
  ensure
    client&.close
  end

  def call(name, tool, headers = {})
    mcp(name, 'tools/call', { 'name' => tool, 'arguments' => { 'id' => 'doc-1', 'text' => 'a note' } }, headers)
  end

  def done(tool)
    [200, { 'jsonrpc' => '2.0', 'id' => 1,
            'result' => { 'resultType' => 'complete', 'content' => [{ 'type' => 'text', 'text' => "#{tool} done" }] } }]
  end

  def refused(status, code, message)
    [status, { 'jsonrpc' => '2.0', 'id' => 1, 'error' => { 'code' => code, 'message' => message } }]
  end
end

api_a = MockLLM::Server.new([12372]).start
api_b = MockLLM::Server.new([12373]).start
server = HomeGateway::Server.new(18248)
# How many requests have reached api_a and api_b.
reached = -> { [api_a, api_b].map { |api| api.stats[:requests] } }
not_allowed = HomeGateway.refused(403, -31006, 'The tool is not allowed')

begin
  HomeGateway.install(HomeGateway.script)

  t.assert('home gateway: rules', 'the script has the lines that this case checks, each once') do
    lines = HomeGateway::SOURCE.lines.map { |line| line.strip.chomp(',') }
    ['"model-a" => "api_a"', '"tokens" => 200', '"reader" => %w[search fetch]', '"writer" => %w[search fetch write]'].each do |line|
      t.assert_equal [line, 1], [line, lines.count(line)]
    end
  end

  # The same request three times on one connection, which stays with the worker
  # that accepted it: no reload is between them, only the change of the line.
  t.assert('home gateway: route', 'after the change to "model-a" => "api_b", the next request for model-a reaches the other API') do
    before = HomeGateway.script
    after = HomeGateway.script('"model-a" => "api_a"' => '"model-a" => "api_b"')
    t.assert_equal [['"model-a" => "api_a",', '"model-a" => "api_b",']],
                   before.lines.zip(after.lines).reject { |a, b| a == b }.map { |lines| lines.map(&:strip) }

    fields, body = HomeGateway.question('writer', 'model-a', 25, 1)
    client = HomeGateway.connect
    [[before, '12372', [1, 0]], [after, '12373', [1, 1]], [before, '12372', [2, 1]]].each do |script, port, requests|
      HomeGateway.install(script)
      status, got, answer, = client.request('POST', '/v1/responses', fields, body)
      t.assert_equal [200, port, [25, 1], requests], [status, got['x-mock-port'], HomeGateway.tokens(answer), reached.call]
      # the key of the client stays at the gateway
      t.assert_nil got['x-mock-authorization']
    end
  ensure
    client&.close
  end

  t.assert('home gateway: route', 'a model that the script does not have, and a body without one, reach no API') do
    before = reached.call
    t.assert_equal [200, '12373', [25, 1]], HomeGateway.ask('writer', 'model-b', 25, 1)
    t.assert_equal [403, nil, nil], HomeGateway.ask('writer', 'model-c', 25, 1)
    t.assert_equal [403, nil, nil], HomeGateway.ask('writer', 'model-a', 25, 1, body: '{"model":"model-a"')
    t.assert_equal [before[0], before[1] + 1], reached.call
  end

  t.assert('home gateway: budget', 'after answers with 50, 45, 55 and 60 tokens, the next request of the key gets 429 and reaches no API') do
    before = reached.call
    [[30, 20], [25, 20], [30, 25], [35, 25]].each do |tokens|
      t.assert_equal [200, '12372', tokens], HomeGateway.ask('reader', 'model-a', *tokens)
    end
    t.assert_equal [before[0] + 4, before[1]], reached.call
    %w[model-a model-b].each { |model| t.assert_equal [429, nil, nil], HomeGateway.ask('reader', model, 30, 20) }
    t.assert_equal [before[0] + 4, before[1]], reached.call
  end

  t.assert('home gateway: budget', 'the other keys pass, also another key of the same client') do
    ['writer', 'reader: other'].each { |name| t.assert_equal [200, '12372', [25, 1]], HomeGateway.ask(name, 'model-a', 25, 1) }
  end

  t.assert('home gateway: budget', 'the key has used 210 tokens, the sum of the answers') do
    t.assert_equal [429, 200], HomeGateway.with_limits('reader', 210, 211)
  end

  t.assert('home gateway: budget', 'with "tokens" => 0 the first request of a key reaches no API, and with 200 the next one passes') do
    before = reached.call
    t.assert_equal [429, 200], HomeGateway.with_limits('reader: limit 0', 0, 200)
    t.assert_equal [before[0] + 1, before[1]], reached.call
  end

  t.assert('home gateway: budget', 'an answer in one piece counts as a stream does') do
    t.assert_equal [200, '12372', [30, 6]], HomeGateway.ask('reader: one piece', 'model-a', 30, 20, stream: false)
    t.assert_equal [429, 200], HomeGateway.with_limits('reader: one piece', 36, 37)
  end

  t.assert('home gateway: budget', 'a stream counts when it has ended, and an estimate when the client left before its last event') do
    fields, body = HomeGateway.question('reader: left early', 'model-a', 30, 20)
    client = HomeGateway.connect
    status, _, events, ending = client.stream('POST', '/v1/responses', fields.merge('x-mock-hold-after' => '5'), body) { |text| text.scan("\n\n").size == 5 }
    t.assert_equal [200, 5, :stopped], [status, events.scan("\n\n").size, ending]
    # five events have passed, and nothing counts yet
    t.assert_equal [429, 200], HomeGateway.with_limits('reader: left early', 0, 1)
    client.close
    deadline = Time.now + HomeGateway::TIMEOUT
    sleep 0.01 until api_a.stats[:held_closed] == 1 || Time.now > deadline
    # 50 of the request that passed meanwhile, 30 for the 120 bytes of the body
    # and 5 for the events
    t.assert_equal [429, 200], HomeGateway.with_limits('reader: left early', 85, 86)
  ensure
    client&.close
  end

  t.assert('home gateway: budget', 'an error of the API reaches the client, and counts nothing') do
    t.assert_equal [500, '12372', nil], HomeGateway.ask('reader: error', 'model-a', 30, 20, headers: { 'x-mock-status' => '500' })
    t.assert_equal [429, 200], HomeGateway.with_limits('reader: error', 0, 1)
  end

  t.assert('home gateway: tools', 'the calls of search and fetch by the reader reach the server, and that of write does not') do
    %w[search fetch].each { |tool| t.assert_equal HomeGateway.done(tool), HomeGateway.call('reader', tool) }
    t.assert_equal not_allowed, HomeGateway.call('reader', 'write')
    t.assert_equal %w[search fetch], server.calls
  end

  t.assert('home gateway: tools', 'the same call of write by the writer reaches the server, without the key') do
    t.assert_equal HomeGateway.done('write'), HomeGateway.call('writer', 'write')
    t.assert_equal %w[search fetch write], server.calls
    head, request = server.requests.last
    t.assert_equal({ 'id' => 'doc-1', 'text' => 'a note' }, request['params']['arguments'])
    t.assert_nil head[/^authorization:/i]
  end

  t.assert('home gateway: tools', 'tools/list gives each client the tools of its line, from an answer in JSON and in an SSE stream') do
    [['application/json', '%s'], ['text/event-stream', "event: message\ndata: %s\n\n"]].each do |type, text|
      server.answering(type, text) do
        { 'reader' => %w[search fetch], 'writer' => %w[search fetch write] }.each do |name, tools|
          before = server.requests.size
          status, answer = HomeGateway.mcp(name, 'tools/list')
          t.assert_equal [200, 1, tools, 'private'],
                         [status, answer['id'], answer['result']['tools'].map { |tool| tool['name'] }, answer['result']['cacheScope']]
          t.assert_equal ['tools/list'], server.requests[before..-1].map { |_, request| request['method'] }
        end
      end
    end
  end

  t.assert('home gateway: tools', 'a tool that no line has, another method, and a call whose header names another tool do not reach the server') do
    before = server.requests.size
    %w[reader writer].each { |name| t.assert_equal not_allowed, HomeGateway.call(name, 'purge') }
    t.assert_equal HomeGateway.refused(404, -32601, 'Method not found'), HomeGateway.mcp('writer', 'resources/list')
    status, answer = HomeGateway.call('reader', 'write', 'Mcp-Name' => 'search')
    t.assert_equal [400, -32020], [status, answer['error']['code']]
    t.assert_equal before, server.requests.size
  end

  t.assert('home gateway: tools', 'server/discover goes on to the server, and an answer without a list of tools gets 502') do
    status, answer = HomeGateway.mcp('reader', 'server/discover')
    t.assert_equal [200, ['2026-07-28']], [status, answer['result']['supportedVersions']]
    ['', '{"jsonrpc":"2.0","id":1,"result":{}}', '{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"Internal error"}}'].each do |text|
      server.answering('application/json', text) do
        t.assert_equal HomeGateway.refused(502, -31003, 'The MCP server gave no list of tools'), HomeGateway.mcp('reader', 'tools/list')
      end
    end
  end

  t.assert('home gateway: tools', 'a changed line of the tools decides the next call') do
    HomeGateway.install(HomeGateway.script('"reader" => %w[search fetch]' => '"reader" => %w[search fetch write]')) do
      t.assert_equal HomeGateway.done('write'), HomeGateway.call('reader', 'write')
    end
    t.assert_equal not_allowed, HomeGateway.call('reader', 'write')
  end

  t.assert('home gateway: keys', 'a request without a key of the script gets 401, and one for another path 404') do
    before = [reached.call, server.requests.size]
    unknown = SecureRandom.hex(32)
    [unknown, ''].each { |key| t.assert_equal [401, nil, nil], HomeGateway.ask(key, 'model-a', 30, 20) }
    # the key with another scheme
    basic = { 'Authorization' => "Basic #{HomeGateway::KEYS['writer']}" }
    t.assert_equal [401, nil, nil], HomeGateway.ask('writer', 'model-a', 30, 20, headers: basic)
    t.assert_equal [401, 401], [HomeGateway.call(unknown, 'search')[0], HomeGateway.mcp('reader', 'tools/list', {}, 'Authorization' => nil)[0]]
    %w[/ /home_gateway.rb /_tools].each do |path|
      client = HomeGateway.connect
      status, = client.request('POST', path, *HomeGateway.question('writer', 'model-a', 30, 20), close: true)
      client.close
      t.assert_equal [path, 404], [path, status]
    end
    t.assert_equal before, [reached.call, server.requests.size]
  end
ensure
  HomeGateway.install(HomeGateway::SOURCE)
  [api_a, api_b, server].each(&:stop)
end

t.report

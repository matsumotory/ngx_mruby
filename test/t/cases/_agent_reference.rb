# The mode "agent_reference" of test/t/cases/_workers.rb, which loads this
# file: the reference agent proxy of examples/agent-proxy with two workers,
# in front of the mock providers of test/soak/mock_llm.rb, the requests that
# the proxy gets, and the keys that the mode prints. Case:
# test/t/cases/agent_reference.rb. Configuration:
# test/conf/workers/agent_reference.conf.
#
# The nginx runs proxy.rb and tables.rb of the example as they are, and the
# http {} block of the example's nginx.conf with the changes of
# EXAMPLE_CHANGES. tables.rb gets more lines, which send the requests of
# providers b and c over https, through the TLS front of the configuration,
# and add a key.
#
# Each request prints "KEY=STATUS|BODY" and, where the case needs them,
# "KEY_same=true|false" (the body is byte for byte what the mock sent) and
# "KEY_headers=name:value,..." (the headers of HEADERS that the response
# has). At the end, "log_ID=LINE" prints the line of the access log of each
# request with the X-Request-Id ID, and "log_generated_id=LINE" the line of
# the request without X-Request-Id, whose id nginx generates ($request_id,
# 32 hexadecimal digits).
#
# The proxy charges a stream in its log handler, which runs after the last
# byte has gone to the client, so the next request can reach the other worker
# before the charge. nginx writes the line of the access log after the log
# handlers of ngx_mruby have run: a request that depends on the budget that a
# stream used up is sent once that line is there (wait_for_charge).
require 'json'
require 'net/http'
require 'socket'
require_relative '../../soak/mock_llm'

EXAMPLE = File.expand_path('../../../examples/agent-proxy', __dir__)
MOCK_A = 12372
MOCK_B = 12373

# The texts of the example's http {} block and what the test puts in their
# place. Each text has to be in the block exactly once.
def example_changes(prefix)
  [
    ['mruby_init /example/proxy.rb;', "mruby_init #{EXAMPLE}/proxy.rb;"],
    ['mruby_init_worker /example/tables.rb;', "mruby_init_worker #{prefix}tables.rb;"],
    ['access_log /dev/stdout agent;', "access_log #{prefix}agent.log agent;"],
    ['server 127.0.0.1:9001;', "server 127.0.0.1:#{MOCK_A};"],
    ['server 127.0.0.1:9002;', 'server 127.0.0.1:18185;'],
    ['server 127.0.0.1:9003;', 'server 127.0.0.1:18185;'],
    # the lines that "Real providers" in the README adds for https, and the
    # pid of the worker that answers, for the requests over the budget
    ['listen 8080;', "listen 127.0.0.1:18180;\n        proxy_ssl_server_name on;\n        proxy_ssl_name $agent_upstream_host;\n" \
                     '        add_header x-worker $pid always;'],
  ]
end

def example_http(prefix)
  inner = File.read(File.join(EXAMPLE, 'nginx.conf'))[/^http \{\n(.*)^\}\n\z/m, 1]
  raise 'examples/agent-proxy/nginx.conf: no http {} block at the end' unless inner

  example_changes(prefix).each do |text, value|
    count = inner.scan(text).size
    raise "examples/agent-proxy/nginx.conf: #{text.inspect} is there #{count} times, not once" unless count == 1

    inner = inner.sub(text) { value }
  end
  inner
end

HEADERS = %w[x-mock-port x-mock-x-api-key x-mock-authorization x-front-sni x-front-host allow retry-after content-type
             x-mock-content-encoding content-encoding].freeze

# The pid of the worker that answered (see example_changes).
WORKER = 'x-worker'

# The request line's path that the TLS front of providers b and c got.
FRONT_URI = 'x-front-uri'

# One request on a connection of its own: [status, headers, body, the pid of
# the worker, the path that the TLS front got].
def reference_request(port, method, path, headers, body = nil)
  Net::HTTP.start('127.0.0.1', port, open_timeout: LIMIT, read_timeout: LIMIT) do |http|
    request = { 'GET' => Net::HTTP::Get, 'POST' => Net::HTTP::Post, 'DELETE' => Net::HTTP::Delete }.fetch(method).new(path)
    headers.each { |name, value| request[name] = value }
    request.body = body if body
    response = http.request(request)
    [response.code, HEADERS.filter_map { |h| "#{h}:#{response[h]}" if response[h] }.join(','), response.body.to_s,
     response[WORKER], response[FRONT_URI]]
  end
end

# Sends a request for a stream, reads the first events of it, and closes the
# connection.
def reference_leave(port, path, headers, body, events)
  TCPSocket.open('127.0.0.1', port) do |socket|
    fields = headers.merge('host' => '127.0.0.1', 'content-length' => body.bytesize)
    socket.write("POST #{path} HTTP/1.1\r\n#{fields.map { |name, value| "#{name}: #{value}\r\n" }.join}\r\n#{body}")
    got = +''
    wait_until("#{events} events of the stream") do
      got << socket.readpartial(65_536)
      got.scan("\n\n").size >= events
    end
  end
end

# Sends a request without a stream whose answer the mock holds after the first
# bytes of its body, or before its header for 0 (x-mock-hold-bytes), and
# closes the connection once these bytes are there.
def reference_leave_answer(port, mock, path, headers, body, bytes)
  before = mock.stats[:held_closed]
  TCPSocket.open('127.0.0.1', port) do |socket|
    fields = headers.merge('host' => '127.0.0.1', 'content-length' => body.bytesize, 'x-mock-hold-bytes' => bytes)
    socket.write("POST #{path} HTTP/1.1\r\n#{fields.map { |name, value| "#{name}: #{value}\r\n" }.join}\r\n#{body}")
    got = +''
    wait_until("#{bytes} bytes of the answer") do
      got << socket.readpartial(65_536) if got.split("\r\n\r\n", 2)[1].to_s.bytesize < bytes
      mock.stats[:held] == 1 && got.split("\r\n\r\n", 2)[1].to_s.bytesize >= bytes
    end
  end
  wait_until('the end of the connection to the mock') { mock.stats[:held_closed] > before }
end

# Sends the header of a request whose body has size bytes and which waits for
# 100 (Continue), and closes the connection without a body. Returns the first
# line that nginx answers: 100 when it would read a body of this size.
def reference_expect(port, path, headers, size)
  TCPSocket.open('127.0.0.1', port) do |socket|
    fields = headers.merge('host' => '127.0.0.1', 'content-length' => size, 'expect' => '100-continue')
    socket.write("POST #{path} HTTP/1.1\r\n#{fields.map { |name, value| "#{name}: #{value}\r\n" }.join}\r\n")
    got = +''
    wait_until('the first line of the answer') do
      got << socket.readpartial(4096)
      got.include?("\r\n")
    end
    got.lines.first.chomp
  end
end

# The lines of the access log that nginx has written to the end.
def log_lines(log)
  return [] unless File.exist?(log)

  File.readlines(log).select { |line| line.end_with?("\n") }.map(&:chomp)
end

# Waits until the access log has the line of the request with this id: its
# log handler has then charged it. Fails after LIMIT seconds (wait_until).
def wait_for_charge(log, id)
  wait_until("the line of the request #{id} in the access log") do
    log_lines(log).any? { |line| JSON.parse(line)['id'] == id }
  end
end

def run_agent_reference(nginx)
  port = MODES['agent_reference'][:http][0]
  mock = MockLLM::Server.new([MOCK_A, MOCK_B]).start
  nginx.values = { '__EXAMPLE_HTTP__' => example_http(nginx.prefix_path('')) }
  workers = nginx.start(1) do
    # providers b and c on https, a key "shared" with the models, the
    # budgets and the credentials of trial and counters of its own, and a key
    # "left" with a budget of 700 tokens and a model of the Responses API
    # whose provider is the mock itself, without the TLS front, and a key
    # "answers" with a budget of 100 tokens
    File.write(nginx.prefix_path('tables.rb'),
               File.read(File.join(EXAMPLE, 'tables.rb')) +
               "AgentProxy::PROVIDERS['b']['upstream'] = 'https://provider_b'\n" \
               "AgentProxy::PROVIDERS['c']['upstream'] = 'https://provider_c'\n" \
               "AgentProxy::KEYS['local-key-shared'] = AgentProxy::KEYS['local-key-trial'].merge('id' => 'shared')\n" \
               "AgentProxy::PROVIDERS['plain'] = AgentProxy::PROVIDERS['b'].merge('upstream' => 'http://provider_a')\n" \
               "AgentProxy::MODELS['mock-gpt-plain'] = AgentProxy::MODELS['mock-gpt'].merge('provider' => 'plain')\n" \
               "AgentProxy::KEYS['local-key-left'] = AgentProxy::KEYS['local-key-team']" \
               ".merge('id' => 'left', 'models' => %w[mock-claude-large mock-gpt-plain], 'tokens' => 700)\n" \
               "AgentProxy::KEYS['local-key-answers'] = AgentProxy::KEYS['local-key-trial']" \
               ".merge('id' => 'answers', 'tokens' => 100)\n")
  end
  out 'workers', workers.join(',')
  out 'master', nginx.pid
  out 'pid_file', nginx.pid_file
  log = nginx.prefix_path('agent.log')

  ids = []
  # Sends a request with the X-Request-Id key and prints what it got. With
  # expected, also whether the body is that text.
  send = lambda do |key, path, headers, body = nil, expected: nil, method: 'POST'|
    ids << key
    status, seen, answer, worker, uri = reference_request(port, method, path, headers.merge('x-request-id' => key), body)
    out key, "#{status}|#{answer[0, 600]}"
    out "#{key}_headers", seen
    out "#{key}_uri", uri if uri
    out "#{key}_same", answer == expected unless expected.nil?
    worker
  end
  team = { 'x-api-key' => 'local-key-team' }
  bearer = { 'authorization' => 'Bearer local-key-team' }
  trial = { 'x-api-key' => 'local-key-trial' }

  send.call('models', '/v1/models?limit=1000', team, method: 'GET')
  send.call('models_trial', '/v1/models', { 'authorization' => 'Bearer local-key-trial' }, method: 'GET')
  send.call('models_none', '/v1/models', {}, method: 'GET')

  # a stream of the Messages API, as Claude Code sends it
  body = MockLLM.request_body(2048, model: 'mock-claude-large', stream: true)
  send.call('stream', '/v1/messages?beta=true', bearer.merge('x-mock-events' => '50'), body,
            expected: MockLLM.stream_body(body, events: 50))
  body = MockLLM.request_body(512, model: 'mock-claude-small')
  send.call('answer', '/v1/messages', team, body, expected: MockLLM.message_body(body))
  # a stream of the Responses API, as Codex sends it, to provider b on https
  body = MockLLM.request_body(1024, model: 'mock-gpt', stream: true, api: :responses)
  send.call('responses', '/v1/responses', bearer.merge('x-mock-events' => '3'), body,
            expected: MockLLM.stream_body(body, api: :responses, events: 3))
  # provider a answers 529, and the request goes to c, another provider of
  # the Messages API; the body of 2 MB is in a temporary file of nginx
  body = MockLLM.request_body(2_000_000, model: 'mock-claude-large', stream: true)
  send.call('fallback', '/v1/messages', team.merge('x-mock-status' => '529', 'x-mock-events' => '5'), body,
            expected: MockLLM.stream_body(body, events: 5))
  # another error of the provider reaches the client as it is
  body = MockLLM.request_body(256, model: 'mock-claude-small')
  send.call('provider_429', '/v1/messages', team.merge('x-mock-status' => '429'), body,
            expected: MockLLM.error_body(429, 'mock: status 429'))

  # the tokens of prompt caching, as Claude Code and Codex use it: a
  # Messages stream with all three kinds, and a Responses stream without the
  # longer lifetime (no cache_write_tokens_details)
  cache = { 'x-mock-cache-write' => '1100', 'x-mock-cache-write-long' => '100', 'x-mock-cache-read' => '10000' }
  body = MockLLM.request_body(2048, model: 'mock-claude-large', stream: true)
  send.call('cache_messages', '/v1/messages', team.merge('x-mock-events' => '2').merge(cache), body,
            expected: MockLLM.stream_body(body, events: 2, cache: MockLLM::Cache.new(1100, 100, 10_000)))
  body = MockLLM.request_body(1024, model: 'mock-gpt', stream: true, api: :responses)
  send.call('cache_responses', '/v1/responses',
            bearer.merge('x-mock-events' => '3', 'x-mock-cache-write' => '1000', 'x-mock-cache-read' => '4000'), body,
            expected: MockLLM.stream_body(body, api: :responses, events: 3, cache: MockLLM::Cache.new(1000, nil, 4000)))
  # a client that accepts a compressed answer, as Claude Code does, and a
  # provider that compresses the stream when it may
  body = MockLLM.request_body(2048, model: 'mock-claude-large', stream: true)
  send.call('compressed', '/v1/messages',
            team.merge('x-mock-events' => '2', 'x-mock-gzip' => 'on', 'accept-encoding' => 'gzip, deflate, br, zstd'), body,
            expected: MockLLM.stream_body(body, events: 2))
  # a request without X-Request-Id, as Claude Code and Codex send them
  ids << 'generated_id'
  status, = reference_request(port, 'GET', '/v1/models', team)
  out 'generated_id', status

  # paths that nginx normalizes to the path of the API: the mock and the
  # front get the path that the proxy checked, with the query
  body = MockLLM.request_body(256, model: 'mock-claude-small', stream: true)
  send.call('path_messages', '/v1/files/file_1/../../messages?beta=true', team.merge('x-mock-events' => '2'), body,
            expected: MockLLM.stream_body(body, events: 2))
  body = MockLLM.request_body(256, model: 'mock-gpt', stream: true, api: :responses)
  send.call('path_responses', '/v1/organizations%2F..%2Fresponses?a=%2F..', bearer.merge('x-mock-events' => '2'), body,
            expected: MockLLM.stream_body(body, api: :responses, events: 2))

  # what the proxy answers itself
  body = MockLLM.request_body(2048, model: 'mock-claude-large', stream: true)
  send.call('no_key', '/v1/messages', {}, body)
  send.call('no_key_responses', '/v1/responses', {}, body)
  send.call('other_api', '/v1/messages', team, MockLLM.request_body(256, model: 'mock-gpt'))
  send.call('other_model', '/v1/messages', trial, MockLLM.request_body(256, model: 'mock-claude-large'))
  send.call('unknown_model', '/v1/responses', team, MockLLM.request_body(256, model: 'mock-unknown', api: :responses))
  send.call('bad_json', '/v1/messages', team, '{"model":')
  send.call('no_model', '/v1/messages', team, '{"max_tokens":1}')
  send.call('duplicate_model', '/v1/messages', team, '{"model":"mock-claude-small","model":"mock-claude-large"}')
  send.call('websocket', '/v1/responses', bearer.merge('upgrade' => 'websocket'), body)
  send.call('other_path', '/v1/complete', team, body)
  send.call('delete_messages', '/v1/messages', team, body, method: 'DELETE')
  send.call('get_responses', '/v1/responses', team, method: 'GET')

  # the budget of trial is 200 tokens: the first stream uses it up, and
  # both workers then answer 429. The requests over the budget go in rounds
  # of 8 at the same time, so that one worker does not take them all, until
  # both workers have answered, at most 25 rounds.
  body = MockLLM.request_body(256, model: 'mock-claude-small', stream: true)
  send.call('budget', '/v1/messages', trial.merge('x-mock-events' => '200'), body,
            expected: MockLLM.stream_body(body, events: 200))
  wait_for_charge(log, 'budget')
  answered_by = []
  rounds = 0
  until answered_by.uniq.size == 2 || rounds == 25
    keys = Array.new(8) { |i| "over_budget_#{rounds * 8 + i}" }
    answers = keys.map do |key|
      Thread.new { reference_request(port, 'POST', '/v1/messages', trial.merge('x-request-id' => key), body) }
    end.map(&:value)
    keys.zip(answers).each do |key, (status, seen, answer, worker)|
      ids << key
      out key, "#{status}|#{answer}"
      out "#{key}_headers", seen
      answered_by << worker
    end
    rounds += 1
  end
  out 'over_budget_requests', answered_by.size
  out 'over_budget_workers', answered_by.uniq.size

  # the budget of a key counts the requests of both APIs: a Responses stream
  # of the key shared (the models and budgets of trial) uses up its 200
  # tokens, and its next Messages request gets 429. The stream also writes
  # to the prompt cache for both lifetimes (cache_write_tokens_details).
  shared = { 'x-api-key' => 'local-key-shared' }
  body = MockLLM.request_body(256, model: 'mock-gpt', stream: true, api: :responses)
  send.call('shared_responses', '/v1/responses',
            shared.merge('x-mock-events' => '150', 'x-mock-cache-write' => '300', 'x-mock-cache-write-long' => '100'), body,
            expected: MockLLM.stream_body(body, api: :responses, events: 150, cache: MockLLM::Cache.new(300, 100, 0)))
  wait_for_charge(log, 'shared_responses')
  send.call('shared_messages', '/v1/messages', shared, MockLLM.request_body(256, model: 'mock-claude-small', stream: true))

  lines = wait_until('a line in the access log for each request') do
    all = log_lines(log)
    all if all.size >= ids.size
  end
  out 'log_lines', lines.size
  lines.each do |line|
    id = JSON.parse(line)['id']
    out "log_#{id.match?(/\A\h{32}\z/) ? 'generated_id' : id}", line
  end

  # a client that closes the connection before the event with the usage: the
  # mock sends the first events and waits (x-mock-hold-after). The two
  # streams use up the 700 tokens of the key.
  left = { 'x-api-key' => 'local-key-left' }
  leaves = [
    ['left_messages', '/v1/messages', 5, MockLLM.request_body(2048, model: 'mock-claude-large', stream: true)],
    ['left_responses', '/v1/responses', 8, MockLLM.request_body(1024, model: 'mock-gpt-plain', stream: true, api: :responses)],
  ]
  leaves.each do |key, path, events, body|
    reference_leave(port, path, left.merge('x-request-id' => key, 'x-mock-hold-after' => events), body, events)
    wait_for_charge(log, key)
    out "log_#{key}", log_lines(log).find { |line| JSON.parse(line)['id'] == key }
  end

  # answers without a stream. Prints the line of the access log of a request.
  charged = lambda do |key|
    wait_for_charge(log, key)
    out "log_#{key}", log_lines(log).find { |line| JSON.parse(line)['id'] == key }
  end
  body = MockLLM.request_body(1024, model: 'mock-gpt', api: :responses)
  send.call('answer_responses', '/v1/responses', bearer, body, expected: MockLLM.response_body(body))
  charged.call('answer_responses')
  body = MockLLM.request_body(2048, model: 'mock-claude-large')
  send.call('answer_cache_messages', '/v1/messages', team.merge(cache), body,
            expected: MockLLM.message_body(body, cache: MockLLM::Cache.new(1100, 100, 10_000)))
  charged.call('answer_cache_messages')
  body = MockLLM.request_body(1024, model: 'mock-gpt', api: :responses)
  send.call('answer_cache_responses', '/v1/responses',
            bearer.merge('x-mock-cache-write' => '1000', 'x-mock-cache-write-long' => '100', 'x-mock-cache-read' => '4000'),
            body, expected: MockLLM.response_body(body, cache: MockLLM::Cache.new(1000, 100, 4000)))
  charged.call('answer_cache_responses')
  body = MockLLM.request_body(512, model: 'mock-claude-large')
  send.call('answer_fallback', '/v1/messages', team.merge('x-mock-status' => '529'), body, expected: MockLLM.message_body(body))
  charged.call('answer_fallback')
  # an answer above the max_size of the body reader
  text = 'x' * (4 * 1024 * 1024)
  body = MockLLM.request_body(512, model: 'mock-claude-small')
  answer = MockLLM.message_body(body, text: text)
  send.call('answer_large', '/v1/messages', team.merge('x-mock-text-bytes' => text.bytesize), body, expected: answer)
  out 'answer_large_bytes', answer.bytesize
  charged.call('answer_large')
  # a provider that compresses an answer although the request does not ask
  # for it; with an accept-encoding of its own, Net::HTTP does not decode it
  _, seen, answer, = reference_request(port, 'POST', '/v1/messages',
                                       team.merge('x-request-id' => 'answer_gzip', 'x-mock-gzip' => 'always',
                                                  'accept-encoding' => 'gzip'), body)
  out 'answer_gzip_headers', seen
  out 'answer_gzip_same', Zlib.gunzip(answer) == MockLLM.message_body(body)
  out 'answer_gzip_bytes', answer.bytesize
  charged.call('answer_gzip')
  # a client that closes the connection after 100 bytes of the answer, and
  # one that does so before the provider has sent anything
  { 'answer_left' => 100, 'answer_unseen' => 0 }.each do |key, bytes|
    reference_leave_answer(port, mock, '/v1/messages', team.merge('x-request-id' => key), body, bytes)
    charged.call(key)
  end
  # a stream whose last event has no usage: response.failed with "usage": null
  failed = MockLLM.request_body(1024, model: 'mock-gpt', stream: true, api: :responses)
  send.call('stream_failed', '/v1/responses', bearer.merge('x-mock-events' => '3', 'x-mock-terminal' => 'failed'), failed,
            expected: MockLLM.stream_body(failed, api: :responses, events: 3, terminal: 'failed'))
  charged.call('stream_failed')
  # a stream that the provider compresses although the request does not ask
  # for it, as answer_gzip above
  _, seen, answer, = reference_request(port, 'POST', '/v1/responses',
                                       bearer.merge('x-request-id' => 'stream_gzip', 'x-mock-gzip' => 'always',
                                                    'x-mock-events' => '3', 'accept-encoding' => 'gzip'), failed)
  out 'stream_gzip_headers', seen
  out 'stream_gzip_same', Zlib.gunzip(answer) == MockLLM.stream_body(failed, api: :responses, events: 3)
  out 'stream_gzip_bytes', answer.bytesize
  charged.call('stream_gzip')
  # one answer uses up the 100 tokens of the key
  answers = { 'x-api-key' => 'local-key-answers' }
  send.call('answer_budget', '/v1/messages', answers, body, expected: MockLLM.message_body(body))
  charged.call('answer_budget')
  send.call('answer_over_budget', '/v1/messages', answers, body)

  # the safeguards field of a request, which goes with a value of
  # anthropic-beta, and the safeguard_results of its answer. The body is
  # written by hand, so that a proxy that wrote it again would change it. The
  # third request goes to the server whose event filter changes events.
  beta = 'dangerous-tool-use-2026-09-03,other-2026-01-01'
  body = '{"model":"mock-claude-large", "stream":true,"safeguards":{"z":[1.50,{"b":null,"a":"\\u00e9\\/"}],"a":1e2},"messages":[]}'
  send.call('safeguards_stream', '/v1/messages?beta=true', team.merge('anthropic-beta' => beta, 'x-mock-events' => '2'), body,
            expected: MockLLM.stream_body(body, events: 2, beta: beta))
  out 'safeguards_results', MockLLM.stream_body(body, events: 2, beta: beta).scan('"safeguard_results":{').size
  charged.call('safeguards_stream')
  _, seen, answer, = reference_request(port, 'POST', '/v1/messages',
                                       { 'host' => 'change.test', 'anthropic-beta' => beta, 'x-mock-events' => '2' }, body)
  out 'safeguards_change_headers', seen
  out 'safeguards_change_same', answer == MockLLM.stream_body(body, events: 2, beta: beta, delta_text: 'HELLO ')
  body = body.sub('"stream":true', '"stream":false')
  send.call('safeguards_answer', '/v1/messages?beta=true', team.merge('anthropic-beta' => beta), body,
            expected: MockLLM.message_body(body, beta: beta))
  charged.call('safeguards_answer')

  # background responses of the Responses API, whose answer comes before the
  # work and without its usage; the last two do not ask for one
  { 'background' => '"background":true', 'background_stream' => '"stream":true,"background":true',
    'background_twice' => '"background":false,"background":true', 'background_case' => '"Background":true',
    'background_text' => '"background":"true"', 'background_false' => '"background":false',
    'background_null' => '"background":null' }.each do |key, member|
    body = "{\"model\":\"mock-gpt\",#{member},\"input\":\"Say hello.\"}"
    send.call(key, '/v1/responses', bearer, body, expected: MockLLM.response_body(body))
    charged.call(key)
  end

  # a body whose model appears in another case as well
  send.call('variant_model', '/v1/messages', team, '{"model":"mock-claude-small","Model":"mock-claude-large"}')
  send.call('left_budget', '/v1/messages', left, MockLLM.request_body(256, model: 'mock-claude-large', stream: true))
  # the largest request of the Messages API, 128 MB
  out 'largest_body', reference_expect(port, '/v1/messages', team, 128_000_000)
ensure
  mock&.stop
end

# The mode "agent_reference" of test/t/cases/_workers.rb, which loads this
# file: the reference agent proxy of examples/agent-proxy with two workers,
# in front of the mock providers of test/soak/mock_llm.rb, the requests that
# the proxy gets, and the keys that the mode prints. Case:
# test/t/cases/agent_reference.rb. Configuration:
# test/conf/workers/agent_reference.conf.
#
# The nginx runs proxy.rb and tables.rb of the example as they are, and the
# http {} block of the example's nginx.conf with the changes of
# EXAMPLE_CHANGES. tables.rb gets one line more, which sends provider b's
# requests over https, through the TLS front of the configuration.
#
# Each request prints "KEY=STATUS|BODY" and, where the case needs them,
# "KEY_same=true|false" (the body is byte for byte what the mock sent) and
# "KEY_headers=name:value,..." (the headers of HEADERS that the response
# has). At the end, "log_ID=LINE" prints the line of the access log of each
# request with the X-Request-Id ID.
require 'json'
require 'net/http'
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

HEADERS = %w[x-mock-port x-mock-x-api-key x-mock-authorization x-front-sni x-front-host retry-after content-type].freeze

# The pid of the worker that answered (see example_changes).
WORKER = 'x-worker'

# One request on a connection of its own: [status, headers, body].
def reference_request(port, method, path, headers, body = nil)
  Net::HTTP.start('127.0.0.1', port, open_timeout: LIMIT, read_timeout: LIMIT) do |http|
    request = method == 'GET' ? Net::HTTP::Get.new(path) : Net::HTTP::Post.new(path)
    headers.each { |name, value| request[name] = value }
    request.body = body if body
    response = http.request(request)
    [response.code, HEADERS.filter_map { |h| "#{h}:#{response[h]}" if response[h] }.join(','), response.body.to_s,
     response[WORKER]]
  end
end

def run_agent_reference(nginx)
  port = MODES['agent_reference'][:http][0]
  mock = MockLLM::Server.new([MOCK_A, MOCK_B]).start
  nginx.values = { '__EXAMPLE_HTTP__' => example_http(nginx.prefix_path('')) }
  workers = nginx.start(1) do
    File.write(nginx.prefix_path('tables.rb'),
               File.read(File.join(EXAMPLE, 'tables.rb')) +
               "AgentProxy::PROVIDERS['b']['upstream'] = 'https://provider_b'\n")
  end
  out 'workers', workers.join(',')
  out 'master', nginx.pid
  out 'pid_file', nginx.pid_file

  ids = []
  # Sends a request with the X-Request-Id key and prints what it got. With
  # expected, also whether the body is that text.
  send = lambda do |key, path, headers, body = nil, expected: nil, method: 'POST'|
    ids << key
    status, seen, answer, worker = reference_request(port, method, path, headers.merge('x-request-id' => key), body)
    out key, "#{status}|#{answer[0, 600]}"
    out "#{key}_headers", seen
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
  # provider a answers 529; the body of 2 MB is in a temporary file of nginx
  body = MockLLM.request_body(2_000_000, model: 'mock-claude-large', stream: true)
  send.call('fallback', '/v1/messages', team.merge('x-mock-status' => '529', 'x-mock-events' => '5'), body,
            expected: MockLLM.stream_body(body, events: 5))
  # another error of the provider reaches the client as it is
  body = MockLLM.request_body(256, model: 'mock-claude-small')
  send.call('provider_429', '/v1/messages', team.merge('x-mock-status' => '429'), body,
            expected: MockLLM.error_body(429, 'mock: status 429'))

  # what the proxy answers itself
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

  # the budget of trial is 200 tokens: the first stream uses it up, and
  # both workers then answer 429. The requests over the budget go in rounds
  # of 8 at the same time, so that one worker does not take them all, until
  # both workers have answered, at most 25 rounds.
  body = MockLLM.request_body(256, model: 'mock-claude-small', stream: true)
  send.call('budget', '/v1/messages', trial.merge('x-mock-events' => '200'), body,
            expected: MockLLM.stream_body(body, events: 200))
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

  log = nginx.prefix_path('agent.log')
  lines = wait_until('a line in the access log for each request') do
    all = File.exist?(log) ? File.readlines(log, chomp: true) : []
    all if all.size >= ids.size
  end
  out 'log_lines', lines.size
  lines.each do |line|
    id = JSON.parse(line)['id']
    out "log_#{id}", line
  end
ensure
  mock&.stop
end

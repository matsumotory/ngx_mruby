# frozen_string_literal: true

# The scenarios of the memory soak test (test/soak/soak.rb), which the
# performance comparison (test/perf/perf.rb) measures as well.
#
# One scenario is one location in test/soak/nginx.conf (or in conf, another
# template in test/soak/) and one client behavior.
#   mode :tcp         one TCP connection per session, exact bytes through EOF
#   mode :keepalive   HTTP/1.1 keep-alive; every response is checked
#   mode :disconnect  one request per connection, closed without reading the
#                     response; one response is checked before the warmup
#   mode :abort       one request per connection: the client reads the
#                     response head and the first ABORT_AFTER_EVENTS events
#                     of a stream, checks them, and closes the connection
#   mode :cut         one request per connection: the upstream resets the
#                     connection in the middle of the stream, and the client
#                     checks that the body it read to EOF is exactly body,
#                     without the end of the chunked body
#
# Fields besides name, path and mode:
#   headers           request headers, or a Proc that makes them when a run
#                     first needs them
#   method            request method (GET when nil)
#   request_body      request body (none when nil), sent with Content-Length
#   body              the expected response body (:abort: the body up to
#                     where the upstream stops writing; the client reads a
#                     prefix of it)
#   response_headers  response headers that must have these values (a nil
#                     value: the header must be absent)
#   conf              the nginx.conf template in test/soak/ (nginx.conf when nil)
#   mock              options of test/soak/mock_llm.rb, which the drivers
#                     start with --port __SOAK_MOCK_PORT__ for the scenario
#                     (no mock when nil)
#   held              true when nginx closes each connection to the mock
#                     before the mock ends its answer: the mock answers
#                     nothing (--silent) and the response comes from another
#                     server, or it holds the stream (--hold-after) that the
#                     event filter ended
#   allowed_log       regular expressions for error.log lines that do not
#                     fail the scenario although they match a failing pattern
#   perf_divisor      the comparison (test/perf/perf.rb) sends PERF_N and
#                     PERF_WARMUP requests divided by this number (1 when
#                     nil): for a request of so many instructions that a
#                     shorter window holds enough GC cycles
Scenario = Struct.new(:name, :path, :headers, :body, :response_headers, :mode, :method, :request_body,
                      :conf, :mock, :held, :allowed_log, :perf_divisor, keyword_init: true) do
  def headers
    self[:headers] = self[:headers].call if self[:headers].is_a?(Proc)
    self[:headers]
  end
end

require_relative 'mock_llm'
require_relative '../t/cases/_signature_tokens'
require_relative '../t/cases/_http_signatures'

ABORT_AFTER_EVENTS = 3

# Request bodies of the agent proxy scenarios: Messages requests of exactly
# 2 KB and 64 KB, and a Responses request of 2 KB, for the model that
# test/soak/handlers/agent_init.rb routes to the mock.
AGENT_BODY_2K = MockLLM.request_body(2048)
AGENT_BODY_64K = MockLLM.request_body(65_536)
AGENT_STREAM_2K = MockLLM.request_body(2048, stream: true)
AGENT_RESPONSES_STREAM_2K = MockLLM.request_body(2048, stream: true, api: :responses)
# Messages requests of 2 KB, 64 KB, 512 KB and 4 MB for the json_read_*
# scenarios: with "model" first (json_read_*) and last (json_read_last_*).
JSON_READ_SIZES = { '2k' => 2048, '64k' => 65_536, '512k' => 524_288, '4m' => 4_194_304 }.freeze
JSON_READ_BODIES = JSON_READ_SIZES.to_h do |label, size|
  [label, [MockLLM.request_body(size), MockLLM.request_body(size, model_last: true)]]
end.freeze
AGENT_JSON = { 'Content-Type' => 'application/json' }.freeze
AGENT_SSE = { 'content-type' => 'text/event-stream' }.freeze

# The answer of the mock for a message (no stream) and for a stream of n
# content_block_delta events, the first `events` events of that stream.
def agent_message(request_body)
  MockLLM.message_body(request_body)
end

def agent_stream(request_body, deltas, events: nil, api: :messages)
  list = MockLLM.stream_events(request_body, api: api, events: deltas)
  (events ? list.first(events) : list).join
end

# What the client of agent_event_change and agent_event_change_slow gets:
# the stream up to its 19th content_block_delta event, with "HELLO " in place
# of "hello ", and the events of test/soak/handlers/agent_event_finish.rb.
AGENT_EVENT_CHANGE_BODY = begin
  events = MockLLM.stream_events(AGENT_STREAM_2K, events: 50)
  first = events.index { |e| e.start_with?("event: content_block_delta\n") }
  last = [%w[content_block_stop {"type":"content_block_stop","index":0}],
          ['message_delta', '{"type":"message_delta","delta":{"stop_reason":"refusal","stop_sequence":null}}'],
          %w[message_stop {"type":"message_stop"}]]
  events.first(first + 19).join.gsub('"hello ', '"HELLO ') +
    last.map { |name, data| "event: #{name}\ndata: #{data}\n\n" }.join
end.freeze

# nginx logs one of these at the error level when the upstream resets or
# closes its connection in the middle of a response: the recv() error of an
# upstream connection (nginx logs errors of upstream connections at the
# error level, and those of client connections at info), or the check for an
# incomplete response in unbuffered mode. The text after "while" is the
# action that nginx was doing on the request at that time; both appear in a
# run of agent_upstream_reset.
UPSTREAM_RESET_LOG = [
  %r{\[error\] .* recv\(\) failed \(104: Connection reset by peer\) while (reading upstream|sending to client), .* upstream: "http://127\.0\.0\.1:\d+/v1/messages"},
  %r{\[error\] .* upstream prematurely closed connection while reading upstream, .* upstream: "http://127\.0\.0\.1:\d+/v1/messages"}
].freeze

# The reference agent proxy (examples/agent-proxy): a Messages stream of 2 KB
# for a model of the example, with the client key of the example.
REFERENCE_STREAM_2K = MockLLM.request_body(2048, model: 'mock-claude-large', stream: true)
REFERENCE_HEADERS = AGENT_JSON.merge('x-api-key' => 'local-key-team').freeze
EXAMPLE_DIR = File.expand_path('../../examples/agent-proxy', __dir__)

# The inside of the http {} block of examples/agent-proxy/nginx.conf for the
# template test/soak/nginx.reference.conf: the Ruby files of the example by
# their path in this checkout, no access log, provider a on the mock, and the
# server on the port of the scenario with the sampling endpoints of
# nginx.conf. Each text that it changes has to be in the block exactly once.
def reference_http
  inner = File.read(File.join(EXAMPLE_DIR, 'nginx.conf'))[/^http \{\n(.*)^\}\n\z/m, 1]
  raise 'examples/agent-proxy/nginx.conf: no http {} block at the end' unless inner

  [
    ['mruby_init /example/proxy.rb;', "mruby_init #{EXAMPLE_DIR}/proxy.rb;"],
    ['mruby_init_worker /example/tables.rb;', "mruby_init_worker #{EXAMPLE_DIR}/tables.rb;"],
    ['access_log /dev/stdout agent;', 'access_log off;'],
    ['server 127.0.0.1:9001;', 'server 127.0.0.1:__SOAK_MOCK_PORT__;'],
    ['listen 8080;', <<~CONF.chomp]
      listen 127.0.0.1:__SOAK_PORT__;

              location = /status {
                  stub_status;
              }

              location = /debug/stats {
                  mruby_content_handler_code '
                      Nginx::Debug.gc
                      Nginx.rputs JSON.generate(Nginx::Debug.stats)
                  ';
              }
    CONF
  ].each do |text, value|
    count = inner.scan(text).size
    raise "examples/agent-proxy/nginx.conf: #{text.inspect} is there #{count} times, not once" unless count == 1

    inner = inner.sub(text) { value }
  end
  inner
end

# The keys and the tokens of the jwt_* scenarios and the signature of
# http_signature, made with the openssl command when a run first needs them: the
# repository holds no key and no token. A module, so that the keys in the file and those that sign are the same,
# whichever object asks for them.
module JwtTokens
  def self.keys
    @keys ||= { 'ES256' => SignatureTokens::Key.new('P-256', 'es256-1'),
                'Ed25519' => SignatureTokens::Key.new('Ed25519', 'ed25519-1') }
  end

  # The path of the JWK Set for the template test/soak/nginx.signature.conf. The
  # worker, which may run as another user, reads it, so it is not in the
  # directory of the private keys.
  def self.keys_file
    @keys_file ||= begin
      dir = Dir.mktmpdir('ngx_mruby_jwks').tap { |d| at_exit { FileUtils.rm_rf(d) } }
      file = File.join(dir, 'keys.jwks')
      File.write(file, JSON.generate('keys' => keys.values.map(&:jwk)))
      File.chmod(0o644, file)
      File.chmod(0o755, dir)
      file
    end
  end

  # A token has the claims of an access token of RFC 9068 and is good for a
  # day.
  def self.headers(algorithm)
    now = Time.now.to_i
    claims = { 'iss' => 'https://auth.example.com', 'aud' => 'https://api.example.com', 'sub' => 'user-1',
               'client_id' => 'client-1', 'scope' => 'tools:read tools:write', 'jti' => 'token-1',
               'iat' => now, 'exp' => now + 86_400 }
    { 'Authorization' => "Bearer #{keys.fetch(algorithm).token(algorithm, claims, 'typ' => 'at+jwt')}" }
  end

  # The fields of a request with a signature of RFC 9421 that is good for a day.
  def self.signed_headers(uri)
    key = keys['Ed25519']
    { 'Host' => 'api.example.com' }.merge(
      HttpSignatures.sign(key, 'ed25519', [['"@method"', 'GET'], ['"@target-uri"', uri]],
                          { 'created' => Time.now.to_i, 'keyid' => key.kid, 'alg' => 'ed25519', 'tag' => 'example-partner-api' })
    )
  end
end

# The line of an attempt that mruby_upstream_first_byte_timeout gave up.
UPSTREAM_GIVEN_UP_LOG = [
  %r{\[error\] .* upstream timed out \(110: Connection timed out\) while reading response header from upstream, .* upstream: "http://127\.0\.0\.1:\d+/v1/messages"}
].freeze

SCENARIOS = [
  Scenario.new(name: 'stream_sleep', conf: 'nginx.stream.conf', mode: :tcp, body: 'stream slept'),
  Scenario.new(name: 'hello', path: '/hello', body: 'hello'),
  Scenario.new(name: 'headers', path: '/headers',
               headers: { 'X-Soak-A' => 'alpha', 'X-Soak-B' => 'beta', 'User-Agent' => 'soak' },
               body: 'alpha,beta,soak',
               response_headers: { 'x-soak-out-a' => 'ALPHA', 'x-soak-out-b' => 'BETA' }),
  Scenario.new(name: 'var', path: '/var?q=soak', body: 'GET:soak'),
  Scenario.new(name: 'filter', path: '/filter', body: 'FILTERED BODY'),
  Scenario.new(name: 'sleep', path: '/sleep', body: 'slept'),
  Scenario.new(name: 'sub_request', path: '/sub_request', body: 'static body'),
  Scenario.new(name: 'file', path: '/file', body: 'file:/file'),
  Scenario.new(name: 'disconnect', path: '/disconnect', body: 'late', mode: :disconnect),
  # a scenario of the performance comparison; the soak runs it only by name
  Scenario.new(name: 'match', path: '/match/soak', body: 'soak'),
  # sub_request with method:, body: and headers:; the soak runs it only by
  # name as well
  Scenario.new(name: 'sub_request_post', path: '/sub_request_post', body: 'POST 2048 alpha'),

  # Shared dictionary scenarios (test/soak/nginx.dict.conf). dict_base has no
  # dictionary, dict_lookup finds one; the difference of dict_get and
  # dict_incr from dict_lookup is the cost of one operation, with the String
  # literal of its key. shared_dict is a soak scenario only.
  Scenario.new(name: 'dict_base', conf: 'nginx.dict.conf', path: '/dict_base', body: 'found'),
  Scenario.new(name: 'dict_lookup', conf: 'nginx.dict.conf', path: '/dict_lookup', body: 'found'),
  Scenario.new(name: 'dict_get', conf: 'nginx.dict.conf', path: '/dict_get', body: 'found'),
  Scenario.new(name: 'dict_incr', conf: 'nginx.dict.conf', path: '/dict_incr', body: 'found'),
  Scenario.new(name: 'shared_dict', conf: 'nginx.dict.conf', path: '/shared_dict', body: 'TypeError bounded'),

  # Signature scenarios (test/soak/nginx.signature.conf): Nginx::Signature::JWT
  # verifies the token of the request, and Nginx::Signature::HTTPMessage the
  # signature of the request. Performance comparison; the soak runs them only
  # by name.
  *%w[ES256 Ed25519].map do |algorithm|
    Scenario.new(name: "jwt_#{algorithm.downcase}", conf: 'nginx.signature.conf', path: '/jwt',
                 headers: -> { JwtTokens.headers(algorithm) }, body: 'user-1', perf_divisor: 10)
  end,
  Scenario.new(name: 'http_signature', conf: 'nginx.signature.conf', path: '/signed',
               headers: -> { JwtTokens.signed_headers('http://api.example.com/signed') }, body: 'ed25519-1', perf_divisor: 10),

  # Agent proxy scenarios (test/soak/nginx.agent.conf, the mock LLM).
  # proxy_*: no Ruby; the baselines of the scenarios of the same shape.
  Scenario.new(name: 'proxy_plain_2k', conf: 'nginx.agent.conf', mock: [],
               method: 'POST', path: '/v1/plain', headers: AGENT_JSON, request_body: AGENT_BODY_2K,
               body: agent_message(AGENT_BODY_2K), response_headers: { 'x-mock-x-api-key' => nil }),
  Scenario.new(name: 'proxy_plain_64k', conf: 'nginx.agent.conf', mock: [],
               method: 'POST', path: '/v1/plain', headers: AGENT_JSON, request_body: AGENT_BODY_64K,
               body: agent_message(AGENT_BODY_64K)),
  Scenario.new(name: 'proxy_stream_plain_50', conf: 'nginx.agent.conf', mock: %w[--events 50],
               method: 'POST', path: '/v1/plain', headers: AGENT_JSON, request_body: AGENT_STREAM_2K,
               body: agent_stream(AGENT_STREAM_2K, 50), response_headers: AGENT_SSE),
  Scenario.new(name: 'proxy_stream_plain_1000', conf: 'nginx.agent.conf', mock: %w[--events 1000],
               method: 'POST', path: '/v1/plain', headers: AGENT_JSON, request_body: AGENT_STREAM_2K,
               body: agent_stream(AGENT_STREAM_2K, 1000), response_headers: AGENT_SSE),
  # responses_stream_plain_*: the same for a Responses stream (POST
  # /v1/responses at the mock), 50 or 1000 response.output_text.delta events
  # and response.completed (58 or 1008 events).
  Scenario.new(name: 'responses_stream_plain_50', conf: 'nginx.agent.conf', mock: %w[--events 50],
               method: 'POST', path: '/v1/responses/plain', headers: AGENT_JSON,
               request_body: AGENT_RESPONSES_STREAM_2K,
               body: agent_stream(AGENT_RESPONSES_STREAM_2K, 50, api: :responses), response_headers: AGENT_SSE),
  Scenario.new(name: 'responses_stream_plain_1000', conf: 'nginx.agent.conf', mock: %w[--events 1000],
               method: 'POST', path: '/v1/responses/plain', headers: AGENT_JSON,
               request_body: AGENT_RESPONSES_STREAM_2K,
               body: agent_stream(AGENT_RESPONSES_STREAM_2K, 1000, api: :responses), response_headers: AGENT_SSE),
  # auth: proxy_plain_2k behind a server rewrite handler that checks the
  # client key and picks the upstream credential.
  Scenario.new(name: 'auth', conf: 'nginx.agent.conf', mock: [],
               method: 'POST', path: '/v1/plain',
               headers: AGENT_JSON.merge('Host' => 'auth.agent.test', 'Authorization' => 'Bearer agent-test-key-1'),
               request_body: AGENT_BODY_2K, body: agent_message(AGENT_BODY_2K),
               response_headers: { 'x-mock-x-api-key' => 'upstream-test-key-a', 'x-mock-authorization' => nil }),
  # route_json_*: proxy_plain_* with an access handler that parses the body
  # and picks the upstream block by its model.
  Scenario.new(name: 'route_json_2k', conf: 'nginx.agent.conf', mock: [],
               method: 'POST', path: '/v1/route', headers: AGENT_JSON, request_body: AGENT_BODY_2K,
               body: agent_message(AGENT_BODY_2K)),
  Scenario.new(name: 'route_json_64k', conf: 'nginx.agent.conf', mock: [],
               method: 'POST', path: '/v1/route', headers: AGENT_JSON, request_body: AGENT_BODY_64K,
               body: agent_message(AGENT_BODY_64K)),
  # json_read_*: proxy_plain_* with an access handler that reads the model
  # with Nginx::Request#body_json; json_read_last_*: the same with "model"
  # after "messages".
  *JSON_READ_BODIES.flat_map do |label, (first, last)|
    [Scenario.new(name: "json_read_#{label}", conf: 'nginx.agent.conf', mock: [],
                  method: 'POST', path: '/v1/json_read', headers: AGENT_JSON, request_body: first,
                  body: agent_message(first)),
     Scenario.new(name: "json_read_last_#{label}", conf: 'nginx.agent.conf', mock: [],
                  method: 'POST', path: '/v1/json_read', headers: AGENT_JSON, request_body: last,
                  body: agent_message(last))]
  end,
  # ruby_call_*: 1 and 10 Ruby calls (mruby_set_code) and nothing else.
  Scenario.new(name: 'ruby_call_1', conf: 'nginx.agent.conf', path: '/ruby_call_1', body: '1'),
  Scenario.new(name: 'ruby_call_10', conf: 'nginx.agent.conf', path: '/ruby_call_10', body: '12345678910'),
  # agent_*: streams through the access handler of route_json_*.
  Scenario.new(name: 'agent_stream', conf: 'nginx.agent.conf', mock: %w[--events 50],
               method: 'POST', path: '/v1/route', headers: AGENT_JSON, request_body: AGENT_STREAM_2K,
               body: agent_stream(AGENT_STREAM_2K, 50), response_headers: AGENT_SSE),
  Scenario.new(name: 'agent_client_abort', conf: 'nginx.agent.conf', mock: %w[--events 50 --hold-after 10],
               method: 'POST', path: '/v1/route', headers: AGENT_JSON, request_body: AGENT_STREAM_2K,
               body: agent_stream(AGENT_STREAM_2K, 50, events: 10), response_headers: AGENT_SSE, mode: :abort),
  Scenario.new(name: 'agent_upstream_reset', conf: 'nginx.agent.conf', mock: %w[--events 50 --reset-after 10],
               method: 'POST', path: '/v1/route', headers: AGENT_JSON, request_body: AGENT_STREAM_2K,
               body: agent_stream(AGENT_STREAM_2K, 50, events: 10), response_headers: AGENT_SSE, mode: :cut,
               allowed_log: UPSTREAM_RESET_LOG),
  # agent_json_read_file: a 64 KB body with "model" last, which nginx writes
  # to a temporary file; the access handler reads three values from it with
  # body_json, and proxy_pass sends the body from the file.
  Scenario.new(name: 'agent_json_read_file', conf: 'nginx.agent.conf', mock: [],
               method: 'POST', path: '/v1/json_read_file', headers: AGENT_JSON,
               request_body: JSON_READ_BODIES['64k'][1], body: agent_message(JSON_READ_BODIES['64k'][1])),
  # agent_responses_stream: agent_stream for a Responses stream, through the
  # same access handler (it reads "model", the first key of both bodies).
  Scenario.new(name: 'agent_responses_stream', conf: 'nginx.agent.conf', mock: %w[--events 50],
               method: 'POST', path: '/v1/responses/route', headers: AGENT_JSON,
               request_body: AGENT_RESPONSES_STREAM_2K,
               body: agent_stream(AGENT_RESPONSES_STREAM_2K, 50, api: :responses), response_headers: AGENT_SSE),

  # First-byte deadline scenarios (test/soak/nginx.first_byte.conf).
  # peer_hook_*: proxy_plain_2k and proxy_stream_plain_50 in a configuration
  # whose other locations have the directive. first_byte_*: the same with a
  # deadline that does not end. agent_first_byte is a soak scenario only: each
  # request has an attempt that is given up, and a response that takes longer
  # than the deadline.
  Scenario.new(name: 'peer_hook_2k', conf: 'nginx.first_byte.conf', mock: [],
               method: 'POST', path: '/v1/plain', headers: AGENT_JSON, request_body: AGENT_BODY_2K,
               body: agent_message(AGENT_BODY_2K)),
  Scenario.new(name: 'peer_hook_stream_50', conf: 'nginx.first_byte.conf', mock: %w[--events 50],
               method: 'POST', path: '/v1/plain', headers: AGENT_JSON, request_body: AGENT_STREAM_2K,
               body: agent_stream(AGENT_STREAM_2K, 50), response_headers: AGENT_SSE),
  Scenario.new(name: 'first_byte_2k', conf: 'nginx.first_byte.conf', mock: [],
               method: 'POST', path: '/v1/first', headers: AGENT_JSON, request_body: AGENT_BODY_2K,
               body: agent_message(AGENT_BODY_2K)),
  Scenario.new(name: 'first_byte_stream_50', conf: 'nginx.first_byte.conf', mock: %w[--events 50],
               method: 'POST', path: '/v1/first', headers: AGENT_JSON, request_body: AGENT_STREAM_2K,
               body: agent_stream(AGENT_STREAM_2K, 50), response_headers: AGENT_SSE),
  Scenario.new(name: 'agent_first_byte', conf: 'nginx.first_byte.conf', mock: %w[--silent],
               method: 'POST', path: '/given_up', headers: AGENT_JSON, request_body: AGENT_BODY_2K,
               body: 'first byte ' * 140, held: true, allowed_log: UPSTREAM_GIVEN_UP_LOG),

  # SSE event filter scenarios (test/soak/nginx.event.conf), on the stream
  # of proxy_stream_plain_* and responses_stream_plain_*. event_plain_*: no
  # filter in the location, in a configuration that has the directive.
  # event_scan_*: the filter frames the stream and runs no Ruby.
  # event_filter_*: Ruby for message_start and message_delta, two calls per
  # request at any length. responses_event_filter_50 and agent_event_filter:
  # Ruby for response.created and response.completed. agent_event_oversize:
  # response.completed is larger than max_size and goes on without Ruby.
  *[50, 1000].flat_map do |n|
    %w[plain scan filter].map do |kind|
      Scenario.new(name: "event_#{kind}_#{n}", conf: 'nginx.event.conf', mock: ['--events', n.to_s],
                   method: 'POST', path: kind == 'filter' ? '/v1/events' : "/v1/#{kind}", headers: AGENT_JSON,
                   request_body: AGENT_STREAM_2K, body: agent_stream(AGENT_STREAM_2K, n), response_headers: AGENT_SSE)
    end
  end,
  *[%w[responses_event_filter_50 /v1/responses/events], %w[agent_event_filter /v1/responses/events],
    %w[agent_event_oversize /v1/responses/oversize]].map do |name, path|
    Scenario.new(name: name, conf: 'nginx.event.conf', mock: %w[--events 50],
                 method: 'POST', path: path, headers: AGENT_JSON, request_body: AGENT_RESPONSES_STREAM_2K,
                 body: agent_stream(AGENT_RESPONSES_STREAM_2K, 50, api: :responses), response_headers: AGENT_SSE)
  end,

  # Scenarios of the event filter with the parameter change
  # (test/soak/nginx.event_change.conf), on the stream of event_*_50.
  # event_change_pass_50: Ruby for each content_block_delta event, which goes
  # on as it came. event_change_data_50: Ruby replaces the data of each.
  # agent_event_change: the same, and the filter ends the response at the 20th
  # while the mock holds the stream after 30 events; nginx closes the
  # connection to the mock and keeps the client's. agent_event_change_slow:
  # the same while nginx writes the response in parts, so that output waits.
  Scenario.new(name: 'event_change_pass_50', conf: 'nginx.event_change.conf', mock: %w[--events 50],
               method: 'POST', path: '/v1/pass', headers: AGENT_JSON, request_body: AGENT_STREAM_2K,
               body: agent_stream(AGENT_STREAM_2K, 50), response_headers: AGENT_SSE, perf_divisor: 10),
  Scenario.new(name: 'event_change_data_50', conf: 'nginx.event_change.conf', mock: %w[--events 50],
               method: 'POST', path: '/v1/data', headers: AGENT_JSON, request_body: AGENT_STREAM_2K,
               body: agent_stream(AGENT_STREAM_2K, 50).gsub('"hello ', '"HELLO '), response_headers: AGENT_SSE,
               perf_divisor: 10),
  *[%w[agent_event_change /v1/finish], %w[agent_event_change_slow /v1/finish_slow]].map do |name, path|
    Scenario.new(name: name, conf: 'nginx.event_change.conf', mock: %w[--events 50 --hold-after 30],
                 method: 'POST', path: path, headers: AGENT_JSON, request_body: AGENT_STREAM_2K,
                 body: AGENT_EVENT_CHANGE_BODY, response_headers: AGENT_SSE, held: true)
  end,

  # Body reader scenarios (test/soak/nginx.body_reader.conf), on the requests
  # of proxy_plain_*. body_plain_*: no reader in the location, in a
  # configuration that has the directive. body_reader_*: the reader keeps the
  # JSON answer of the mock (229 or 231 bytes, with its Content-Length) and
  # runs agent_body_usage.rb at its end, once per request. agent_body_reader
  # is the soak scenario of the reader, with the request of body_reader_2k.
  *[['2k', AGENT_BODY_2K], ['64k', AGENT_BODY_64K]].flat_map do |label, request|
    [%w[plain /v1/plain], %w[reader /v1/read]].map do |kind, path|
      Scenario.new(name: "body_#{kind}_#{label}", conf: 'nginx.body_reader.conf', mock: [],
                   method: 'POST', path: path, headers: AGENT_JSON, request_body: request,
                   body: agent_message(request))
    end
  end,
  Scenario.new(name: 'agent_body_reader', conf: 'nginx.body_reader.conf', mock: [],
               method: 'POST', path: '/v1/read', headers: AGENT_JSON, request_body: AGENT_BODY_2K,
               body: agent_message(AGENT_BODY_2K)),

  # The reference agent proxy (test/soak/nginx.reference.conf), end to end:
  # the key, the model of the body and the budget in the access handler, the
  # event filter for message_start and message_delta, and the log handler
  # that charges the usage to the shared dictionary, with the credential of
  # the provider in place of the client's.
  Scenario.new(name: 'reference_stream_50', conf: 'nginx.reference.conf', mock: %w[--events 50],
               method: 'POST', path: '/v1/messages', headers: REFERENCE_HEADERS, request_body: REFERENCE_STREAM_2K,
               body: agent_stream(REFERENCE_STREAM_2K, 50),
               response_headers: AGENT_SSE.merge('x-mock-x-api-key' => 'local-upstream-a'))
].each do |s|
  s.mode ||= :keepalive
  s.method ||= 'GET'
  s[:headers] ||= {}
  s.response_headers ||= {}
  s.conf ||= 'nginx.conf'
  s.allowed_log ||= []
end.freeze

# Returns true when the response is the one the scenario expects.
def expected_response?(scenario, status, headers, body)
  status == 200 && body == scenario.body &&
    scenario.response_headers.all? { |k, v| headers[k] == v }
end

# Sends the scenario's request on client (see Client#request).
def scenario_request(client, scenario, close: false)
  client.request(scenario.method, scenario.path, scenario.headers, scenario.request_body, close: close)
end

# Sends the request of an :abort or :cut scenario on client and checks what
# arrives. Returns nil when it is what the scenario expects, else a message.
# The caller closes the client.
def stream_problem(client, scenario)
  if scenario.mode == :abort
    status, headers, body, ending = client.stream(scenario.method, scenario.path, scenario.headers,
                                                  scenario.request_body) { |b| b.scan("\n\n").size >= ABORT_AFTER_EVENTS }
    ok = ending == :stopped && scenario.body.start_with?(body)
  else
    status, headers, body, ending = client.stream(scenario.method, scenario.path, scenario.headers,
                                                  scenario.request_body) { false }
    ok = ending == :cut && body == scenario.body
  end
  return nil if ok && status == 200 && scenario.response_headers.all? { |k, v| headers[k] == v }

  "#{scenario.path}: unexpected response #{status} (#{ending}, #{body.bytesize} bytes) #{body[0, 200].inspect} #{headers.inspect}"
end

# Relaying model API requests

Put nginx between an AI application and its model APIs. Ruby checks the
client key and selects an upstream. Run the proxy locally to see which
provider receives a request and how many tokens it uses.

This example uses the v3 development branch. It relays Anthropic Messages
API and OpenAI Responses API requests in their original formats. MCP tool
calls and A2A communication between agents are outside its scope.

## Run the reference proxy

[`examples/agent-proxy`](../../examples/agent-proxy/README.md) includes a proxy
and three mock providers. Start them with Git and Docker Compose. You do
not need a provider account.

```sh
git clone --depth 1 --branch next https://github.com/matsumotory/ngx_mruby.git
cd ngx_mruby/examples/agent-proxy
docker compose up --build --wait
```

### Send a request

If the proxy is already running, start here. In `examples/agent-proxy`,
send a request to the Messages API mock and check the log.

```sh
curl -K team.conf localhost:8080/v1/messages -H 'x-request-id: req-1' -H 'x-mock-events: 2' --data-binary @message.json
docker compose logs --no-log-prefix nginx | grep '"req-1"'
```

The last command prints the line that the proxy wrote for the request:
the client of the key, the model, the provider, the tokens and the price
in millionths of a dollar.

```json
{"id":"req-1","client":"team","model":"mock-claude-large","provider":"a","status":200,"upstream_status":"200","input_tokens":"31","output_tokens":"2","micro_usd":"123"}
```

### How nginx and Ruby share the work

nginx relays each server-sent event from `/v1/messages` or `/v1/responses` as it arrives. Ruby selects the provider credential.

`nginx.conf` of the example gives the parts of the request to Ruby. The
access handler `AgentProxy.admit` checks the key, the `model` of the body
and the budgets of the key, and chooses the provider. The event filter
hands the events with the usage (`message_start`, `message_delta` and the
terminal `response.*` events) to `AgentProxy.read_usage` while the stream
passes, and the body reader lets `AgentProxy.read_answer` read the usage of
an answer without a stream at its end. The log handler `AgentProxy.charge`
charges the usage to the key before `access_log` writes the line:

```nginx
mruby_log_handler_code 'AgentProxy.charge(Nginx::Request.new)';

proxy_set_header x-api-key $agent_upstream_api_key;
proxy_set_header Authorization $agent_upstream_authorization;
proxy_set_header Accept-Encoding "";
```

The event filter and the body reader do not decode a compressed response, so
the proxy clears `Accept-Encoding` before the request goes to the provider.
`tables.rb` holds the keys, the models and the providers. A model names the
path of its API, its provider, the provider of the same API that gets the
request when the first answers 529, and the prices of its input, output and
prompt-cache tokens:

```ruby
MODELS = {
  'mock-claude-large' => {
    'api' => '/v1/messages', 'provider' => 'a', 'fallback' => 'c',
    'prices' => {
      'input' => 3_000_000, 'output' => 15_000_000, 'cache_write' => 3_750_000,
      'cache_write_long' => 6_000_000, 'cache_read' => 300_000
    },
    'display_name' => 'Mock Claude Large', 'created_at' => '2026-12-01T00:00:00Z'
  },
  # the other models
}
```

The README of the example runs every step and states its output: the
cache tokens, a key over its budget, the 529 fallback and the errors that
the proxy answers itself. [`agent_reference.rb`](../../test/t/cases/agent_reference.rb)
runs the same files with two workers, with two of the providers on https.

The proxy and recipes have been tested on v3.0.0-rc.1 and `next`. The diagrams follow the relay stages in the [v3 plan](../proposals/v3-plan.md#agent-proxy-the-v3-use-case).

## Recipes that run today

The recipes below are a smaller configuration than the reference proxy,
and the integration test `agent_proxy.rb` checks each of them. They check
the key in a server rewrite handler and limit the concurrent streams of a
key with `limit_conn`; they keep no budget and have no fallback. The
configuration serves both APIs with the same recipes. In front of a mock
of the two APIs, which the test client starts on ports 12372 and 12373
(`test/soak/mock_llm.rb`):

- `agent_proxy_auth.rb`, a server rewrite handler, looks up the client key
  in `Authorization` (`Bearer`) or `x-api-key`. An unknown key gets 401,
  and `error_page 401 @agent_proxy_401` gives it a JSON body in the error
  format of the API; the request does not reach the upstream.
- `limit_conn` per client key allows one request at a time. A second
  request of the key while the first streams gets 429 with a JSON body and
  `retry-after`, through the status 460, which no upstream sends, so that
  an upstream's own 429 passes unchanged.
- `agent_proxy_route.rb`, an access handler, reads the `model` of the JSON
  body, chooses the upstream block, and sets the credential that the
  upstream gets in place of the client's. A model without an upstream gets
  403. A body that is not JSON gets 400, and so does one that has the model
  twice or also in another case
  ([Read one value of a JSON request body](body-json.md) says why).
- `proxy_pass` relays the response as it arrives (`proxy_buffering off`).
  An error of the upstream, such as 529, reaches the client with its body.
- `agent_proxy_log.rb`, a log handler, writes one line per request with
  the key id and `$upstream_status`.

```sample
label: development
case: test/t/cases/agent_proxy.rb
conf: test/conf/conf.d/60-agent-proxy.conf
script: test/html/agent_proxy_auth.rb
script: test/html/agent_proxy_route.rb
script: test/html/agent_proxy_log.rb
compared: test/html/agent_proxy_auth.expected
compared: test/html/agent_proxy_route.expected
compared: test/html/agent_proxy_limit.expected
compared: test/html/agent_proxy_log.expected
```

The client of the test (`test/t/cases/_agent_proxy_client.rb`) sends the
requests of each recipe to `/v1/messages` and prints one value per line;
the files above are the values that the case compares for the Messages
API. The case compares the same recipes for `/v1/responses`, and that a
stream of 50 deltas of each API arrives byte for byte.

## Implementation status and the v3 target

The `next` branch includes the following features and the reference proxy.

The diagrams of the completed v3 design are further down this page, in the sections
[The v3 request](#the-v3-request),
[The v3 streamed response](#the-v3-streamed-response) and
[The v3 endpoints](#the-v3-endpoints).
Use this status vocabulary when implementing from this page. `implemented`
means present on `next`, not released in v2. `planned` means the agreed plan
names the work, not that an API or executable example is available.
`under-design` is reserved for unresolved details; no proposal becomes an
implemented contract merely because it appears in documentation.

<a id="implemented-on-next-request-policy"></a>

### Request policy

Client-key checks, a per-key concurrent-request limit, model routing and
credential replacement are implemented. The [local trial](../../examples/start/README.md#model-routing)
lets you exercise routing and key replacement; the complete recipes above
are checked by [`agent_proxy.rb`](../../test/t/cases/agent_proxy.rb).

<a id="implemented-on-next-streamed-relay"></a>

### Streamed relay

The integration case checks, against mock upstreams, that the relay passes
Messages API and Responses API streams through byte for byte, upstream
errors included. It does not test the relay against a provider's real API,
and the relay does not convert between API formats.

<a id="implemented-on-next-first-byte-deadline"></a>

### First-byte deadline

[`mruby_upstream_first_byte_timeout`](../directives/README.md#mruby_upstream_first_byte_timeout)
bounds the wait for the header of a provider's response, apart from
`proxy_read_timeout`, which a stream needs longer than its longest pause.
In the location of a recipe above, which names its upstream block by a
variable, it reads:

```nginx
location = /v1/messages {
    mruby_upstream_first_byte_timeout 20s;
    proxy_read_timeout 600s;
    # the handlers and the proxy_pass of the recipe
}
```

If a provider accepts the request and then sends nothing, nginx gives up
after 20 seconds, and the client gets 504. A stream that has begun may pause for up to
600 seconds. With `proxy_next_upstream timeout non_idempotent`, nginx sends
the request to the next server of the block instead; a POST that the first
provider has already begun to process is then processed twice.
[`upstream_first_byte_timeout.rb`](../../test/t/cases/upstream_first_byte_timeout.rb)
checks the directive against servers that answer late, in parts or never,
not with the recipes above.

<a id="implemented-on-next-usage-from-the-event-stream"></a>

### Reading token usage

[`mruby_output_event_filter`](../directives/README.md#mruby_output_event_filter-and-mruby_output_event_filter_code)
frames the provider's stream in C and runs Ruby once for each event that
`events=` lists, after nginx's next filter took its bytes; the bytes go on
to the client unchanged. In that code, `Nginx::Filter::Event#json` reads
the usage of `message_start` and `message_delta`, or of the terminal
`response.*` event, and the variables `$mruby_event_count`,
`$mruby_event_last` and `$mruby_event_first_time` give `access_log` the
filter's counts without Ruby. [`event_filter.rb`](../../test/t/cases/event_filter.rb)
checks it against Messages API and Responses API streams from a mock; the directive
reference has a location that logs the output tokens. The filter does not
decode `Content-Encoding`, so a location in front of a provider that
compresses its stream clears `Accept-Encoding`.

<a id="implemented-on-next-the-reference-proxy"></a>

### Reference proxy configuration

[The reference proxy](#run-the-reference-proxy) puts these parts together
in one configuration for Claude Code and Codex: the token and money
budgets of each key in a shared dictionary, charged by the log handler
from the usage of the response, the tokens of prompt caching included, the
Host and credential of each provider, a fallback provider of the Messages
API on 529, `GET /v1/models` for each key, and 400 for a request to
upgrade to WebSocket and for a background response of the Responses API,
whose answer comes without the usage. The usage comes from the events of a
stream, or from the JSON of an answer without one. A response whose usage
the proxy cannot read, such as a stream that the client leaves before the
event with the usage, is charged by an estimate;
[the README](../../examples/agent-proxy/README.md#what-the-example-leaves-out)
lists what it leaves out.

On 2026-12-07, Claude Code 2.1.221 and Codex CLI 0.174.0 were run through
the reference proxy, with the Anthropic API and the OpenAI API as its
providers. Both clients worked with the settings below. The run found two
defects of the example, which it no longer has: it did not count the
tokens of prompt caching, and it did not read the events of a stream that
the provider compressed. On 2026-12-08, the corrected proxy was run the
same way, with Claude Code, Codex and curl. Every stream arrived
uncompressed and was charged, although the clients asked for compressed
answers. The cache writes and
cache reads of the Messages API were charged as Claude Code's own record
of the usage shows them. The cache writes of the Responses API were
charged as Codex's record shows them; the run saw no cache read of the
Responses API from a real client, and the tests check that path with the
mock.

The stable v2 documentation describes current behavior. Planned v3 APIs
must not be copied into a v2 configuration. A future API example is not
runnable evidence until its implementation and corresponding tests land.

## The providers' terms for a proxy like this one

The reference proxy sends each request to a provider with a credential of
the operator. Before members of a team use it, check the operator's setup
against the terms of each provider. The points below come from the terms
and documentation listed after them, read on 2026-12-07; they are not
legal advice, and the terms change.

- The credential that the proxy sends upstream is an API key of the
  operator's own organization: an API key of the Claude Console, or a
  project key of the OpenAI API. It is not the token of a subscription.
  It stays on the server, and the members do not get it.
- Each client sets its own key of the proxy, in `ANTHROPIC_AUTH_TOKEN` or
  `ANTHROPIC_API_KEY` for Claude Code. Without one, Claude Code sends the
  token of its saved claude.ai sign-in to the proxy. The reference proxy
  answers a token that `tables.rb` does not list with 401 and does not log
  it. That is a choice of the example: Anthropic's gateway documentation
  also describes gateways that forward a developer's own sign-in.
- The proxy does not change `User-Agent`, nor the attribution block that
  Claude Code puts at the start of the system prompt.
- The proxy is for the authorized members of the operator's organization.
  Offering it to people outside the organization needs the agreement of
  Anthropic and the approval of OpenAI: see "Can customers offer Claude
  Code in their products?" in [Legal and compliance](https://code.claude.com/docs/en/legal-and-compliance),
  D.4 of Anthropic's [Commercial Terms](https://www.anthropic.com/legal/commercial-terms),
  "Providing access to our models" in OpenAI's [Usage Policies](https://openai.com/policies/usage-policies/),
  and 3.1 of OpenAI's [Services Agreement](https://openai.com/policies/services-agreement/).
- OpenAI counts the sharing of an API key against its terms and asks each
  member of an organization for a project key of their own
  ([Best practices for API key safety](https://help.openai.com/en/articles/5112595)).
  A key of `tables.rb` may carry `credentials`: the credential that the
  proxy sends to a provider for that key, in place of the provider's. Give
  each member, or each use, a project key of its own this way.
- Claude Code's requests go to Claude models only: Anthropic does not
  support sending Claude Code to models other than Claude through a
  gateway ([Other LLM gateways](https://code.claude.com/docs/en/llm-gateway)). The
  fallback of a model is another provider of the same API and the same
  model, for a 529 (overloaded) only. It is not a way to switch to the key
  of another organization to get around a rate limit.
- The API credits that come with a Max, Ultra or Team plan are not for
  interactive Claude Code sessions
  ([API credits for subscribers](https://platform.claude.com/docs/en/about-claude/api-credits-for-subscribers)).
  Check which balance pays for the requests before the proxy sends Claude
  Code's requests with such a key.
- The example logs no prompt and no credential. A log that records the
  prompts needs notice to the members and their consent, and still leaves
  out the credentials.
- ngx_mruby is not affiliated with Anthropic or OpenAI. Neither of them
  recommends or maintains this proxy.
- Claude Code through a gateway is outside a HIPAA configuration (Legal
  and compliance). The OpenAI services may be used only in the countries
  and regions that OpenAI supports (16.12 of the Services Agreement).

<a id="connect-claude-code"></a>

## Point a Messages API client at the proxy

Claude Code sends the Messages API to the URL in `ANTHROPIC_BASE_URL`.
`ANTHROPIC_AUTH_TOKEN` goes in `Authorization` as a bearer token, and
`ANTHROPIC_API_KEY` in `x-api-key`; the reference proxy reads either. With
`CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY=1`, Claude Code also asks the
proxy for `GET /v1/models?limit=1000` when it starts and adds the models
whose id contains `claude` or `anthropic` to `/model`. For the reference
proxy on this machine, the variables go in the `env` block of
`settings.json`, beside the model:

```json
{
  "env": {
    "ANTHROPIC_BASE_URL": "http://localhost:8080",
    "ANTHROPIC_AUTH_TOKEN": "local-key-team",
    "ANTHROPIC_DEFAULT_HAIKU_MODEL": "mock-claude-small",
    "CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY": "1"
  },
  "model": "mock-claude-large"
}
```

`model` is the model that a session starts with. Without it, Claude Code
starts with its default Claude model, which no key of the reference proxy
may use, and the first prompt gets 403; `/model` lists the models of the
proxy as well. `ANTHROPIC_DEFAULT_HAIKU_MODEL` names a model of the key
for Claude Code's requests to its small model. `/status` in Claude Code
shows the base URL that it uses.

In the run of 2026-12-07, Claude Code 2.1.221 sent
`Accept-Encoding: gzip, deflate, br, zstd`, which the proxy clears, and
used prompt caching on every request, so that most of its input tokens
were cache writes and cache reads. In `claude -p` with
`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, it sent no `GET /v1/models`,
also with the discovery variable set. What Claude Code expects of a
proxy, from its documentation of 2026-12-06; the run of 2026-12-07
confirmed the query `?beta=true` and the 404 of `HEAD /api/hello`:

- Inference posts to `/v1/messages?beta=true`. The location
  `= /v1/messages` matches the path, and `$is_args$args` in `proxy_pass`
  sends the query on.
- `anthropic-version` and `anthropic-beta` reach the provider unchanged; the
  proxy replaces only the two credential headers.
- In auto mode, Claude Code can ask the provider to review tool calls: a
  value of `anthropic-beta` goes with the field `safeguards` of the body, and
  the review comes back in `safeguard_results`, in the last `message_delta`
  or at the top of an answer without a stream (from the documentation of
  2026-12-26). The proxy passes the header, the body and the response on byte
  for byte, which `agent_reference.rb` checks for both forms of the response.
  An event filter with the parameter `change` keeps the field as long as its
  code does not replace the data of that event.
- The discovery request has a timeout of 3 seconds, and a redirect fails
  it, so `/v1/models` is answered by the proxy itself.
- `retry-after` is read as seconds; above 60, Claude Code shows the error
  at once instead of retrying. The 429 of a used-up budget has
  `retry-after: 3600`, so Claude Code does not retry it.
- Errors of the provider go to Claude Code unchanged. In the reference
  proxy, `proxy_intercept_errors` takes only a 529, which goes to the
  fallback provider; every other error reaches Claude Code as it is.
- `/v1/messages/count_tokens` is optional: without it, Claude Code estimates
  the context usage from characters. The reference proxy answers it with
  404.
- Claude Code sends `HEAD /api/hello` to warm the connection, and a proxy
  may reject it; the reference proxy answers 404.

Sources: [Connect Claude Code to an LLM gateway](https://code.claude.com/docs/en/llm-gateway-connect)
and [Claude Code gateway compatibility guide](https://code.claude.com/docs/en/llm-gateway-protocol).

<a id="connect-codex"></a>

## Point a Responses API client at the proxy

Codex sends the Responses API to a provider of `config.toml`. A provider
of your own has `base_url`, to which Codex adds `/responses`, and `env_key`,
the environment variable whose value Codex sends as a bearer token in
`Authorization`. `wire_api` has one value, `responses`. Codex uses the
WebSocket transport of the Responses API only with `supports_websockets =
true`, which is off by default; the reference proxy relays HTTP only.

```toml
model = "mock-gpt"
model_provider = "ngx_mruby"

[model_providers.ngx_mruby]
name = "ngx_mruby reference proxy"
base_url = "http://localhost:8080/v1"
env_key = "NGX_MRUBY_PROXY_KEY"
wire_api = "responses"
```

With this configuration, Codex sends its requests to the proxy, and with
`NGX_MRUBY_PROXY_KEY=local-key-team` in its environment, it sends that key. `stream_idle_timeout_ms`, 300000 by default,
is how long Codex waits for the next event of a stream; `proxy_read_timeout`
of the proxy is above it. Codex reads its list of models from
`{base_url}/models` in a format of its own, not in that of the Models API
which the reference proxy answers for Claude Code.

In the run of 2026-12-07, Codex CLI 0.174.0 worked with the provider block
as written. It sent `Accept-Encoding: zstd,gzip`, which the proxy clears
as well, and no `GET /v1/models`. `codex exec` in a directory outside a
git repository needs `--skip-git-repo-check`. Codex sends a failed request
again up to `request_max_retries` times (4 by default) and a broken stream
up to `stream_max_retries` times (5). Each attempt is a new request to
the provider, so lower values bound the requests that one failure adds.

Sources: [Advanced configuration](https://learn.chatgpt.com/docs/config-file/config-advanced)
and [Configuration reference](https://learn.chatgpt.com/docs/config-file/config-reference)
of Codex, read on 2026-12-06, and its source at
[`4a7cc49`](https://github.com/openai/codex/tree/4a7cc49a2350e06aed1fcda8125a043bc18ed36b):
`ModelProviderInfo` in `codex-rs/model-provider-info/src/lib.rs` (the default
base URL `https://api.openai.com/v1`, `env_key`, `supports_websockets`),
`codex-rs/codex-api/src/endpoint/responses.rs` and `models.rs` (the paths
`/responses` and `models`), and `codex-rs/model-provider/src/auth.rs` with
`bearer_auth_provider.rs` (the key of `env_key` as `Authorization: Bearer`).

## Trace requests with OpenTelemetry

nginx's [`ngx_otel_module`](https://nginx.org/en/docs/ngx_otel_module.html)
exports a span for each request over OTLP/gRPC and passes the W3C trace
context to the provider. It is not part of ngx_mruby or of the image of the
examples: it is a dynamic module ([nginx-otel](https://github.com/nginx/nginx-otel))
built with CMake against the `objs` directory of the nginx source that the
nginx loading it was built from (`--with-compat`), on the same operating
system. Its build uses gRPC, for which its README installs `libc-ares-dev`
and `libre2-dev` besides CMake. nginx.org also packages it as
`nginx-module-otel` for its own nginx packages, which do not contain
ngx_mruby.

With the module built, these lines trace the requests of the reference
proxy. The span attributes read the variables that `AgentProxy.admit` and
`AgentProxy.route` assign in the access phase and `AgentProxy.charge` at the
end of the request. The `gen_ai.*` names are those of the OpenTelemetry
semantic conventions for generative AI, in the version that
[the observability guide](observability.md#the-sample) names:

```nginx
load_module modules/ngx_otel_module.so;

http {
    otel_exporter {
        endpoint localhost:4317;
    }
    otel_service_name agent-proxy;

    map $uri $gen_ai_operation {
        /v1/messages  chat;
        /v1/responses chat;
        default       "-";
    }
    # The providers of tables.rb by the names of the semantic conventions.
    map $agent_provider $gen_ai_provider {
        a       anthropic;
        b       openai;
        c       anthropic;
        default "-";
    }

    server {
        otel_trace on;
        otel_trace_context propagate;
        otel_span_attr agent.client $agent_client;
        otel_span_attr agent.provider $agent_provider;
        otel_span_attr gen_ai.operation.name $gen_ai_operation;
        otel_span_attr gen_ai.provider.name $gen_ai_provider;
        otel_span_attr gen_ai.request.model $agent_model;
        otel_span_attr gen_ai.usage.input_tokens $agent_input_tokens;
        otel_span_attr gen_ai.usage.output_tokens $agent_output_tokens;
        # the rest of the server of examples/agent-proxy/nginx.conf
    }
}
```

`$otel_trace_id` gives the id of the trace to `log_format`, so that a line of
the access log leads to its trace. The token counts are assigned by the log
handler, and a span attribute that reads their variables sees them: the
mruby log handlers run before the log handler of the module, which reads
the attributes at the end of the request. The test of
[the observability guide](observability.md) builds the module against the
nginx of the test and checks this with an event filter and a log handler;
it does not run this configuration of the reference proxy. That guide also
shows how to build the module and its limits.

<a id="the-request-in-v30"></a>

## The v3 request

```diagram
agent-proxy-request
label: development
caption: The steps of a request through the model API relay, in their order on `next`. `agent_proxy.rb` checks the recipes, and `agent_reference.rb` the reference proxy.
source: docs/proposals/v3-plan.md 414-454 565-583
source: test/conf/conf.d/60-agent-proxy.conf 14-111
source: examples/agent-proxy/nginx.conf 13-124
at: 48ec46aaa 2026-12-07
key: The client key is checked; an unknown key gets 401 with a JSON body
limit: The recipes limit the concurrent streams of a key with `limit_conn`; a second stream gets 429
route: The access handler reads the `model` of the body; 403 for a model that the key may not use
budget: The reference proxy checks the key's budgets in a shared dictionary (429 when used up), then chooses the provider and swaps the credential
upstream: `proxy_pass` sends the request with the provider's credential, Host and TLS server name, without `Accept-Encoding`
fallback: A 529 of the provider goes to `@fallback` before anything reaches the client, and on to another provider of the same API
answer: Every other answer of the provider, a stream or an error, reaches the client unchanged
```

<a id="the-streamed-response-in-v30"></a>

## The v3 streamed response

```diagram
agent-proxy-stream
label: development
caption: How the model API relay passes a streamed response on and charges its usage, in the order of the steps on `next`.
source: docs/proposals/v3-plan.md 414-454 565-583
source: test/conf/conf.d/60-agent-proxy.conf 44-55
source: examples/agent-proxy/nginx.conf 74-102
at: 48ec46aaa 2026-12-07
deadline: The first-byte deadline gives up a provider that sends no response header in time (`upstream_first_byte_timeout.rb`)
relay: nginx relays the events of the provider byte for byte as they arrive (`agent_proxy.rb`)
frame: The event filter frames the events in C and calls Ruby once for each listed event (`event_filter.rb`)
usage: `AgentProxy.read_usage` keeps the input, output and prompt-cache tokens of the events that carry the usage
charge: At the end of the request, the log handler `AgentProxy.charge` charges the key and assigns the tokens and the price
cost: Then `access_log` writes the line of the request with the tokens and the price (`log_before_access_log.rb`)
```

<a id="the-endpoints-in-v30"></a>

## The v3 endpoints

```diagram
agent-proxy-endpoints
label: development
caption: What the model API relay answers itself, what it passes through and what it refuses, by kind of request.
source: docs/proposals/v3-plan.md 431-454
source: test/conf/conf.d/60-agent-proxy.conf 93-110
source: examples/agent-proxy/nginx.conf 104-133
at: 48ec46aaa 2026-12-07
own-errors: The proxy answers 401 and 429 itself, and the reference proxy also 400, 403 and 405, with JSON bodies in the error format of the API
models: The proxy answers `GET /v1/models` itself, with the models of the key
pass: `POST /v1/messages` and `POST /v1/responses` pass through with their streams, unchanged
upstream-errors: An error of the provider reaches the client with its body; the client gets 504 when no response header comes in time
upgrade: The reference proxy refuses a request to upgrade to the WebSocket transport of the Responses API with 400
```

The plan of this model API relay, its protocol scope and the order of its steps
are in
[Agent proxy: the v3 use case](../proposals/v3-plan.md#agent-proxy-the-v3-use-case)
of the v3 plan. A sample of a planned feature appears on this page when
the feature and its test merge.

## Cost per request

The perf lane counts the instructions that nginx runs per request with
callgrind (`test/perf/compare.sh`). Its handlers `agent_auth.rb` and
`agent_route.rb` of `test/soak/handlers/` look up the client key and route by the `model` of the body as the recipes above do,
in the perf lane's own configuration. On 2026-10-14, with `PERF_N=20000`
and nginx 1.31.6, in an Ubuntu 22.04 container on aarch64, the tree of
`next` at `bc2488a` with mruby 4.0.0 (#561) measured:

| What | Instructions per request (without GC) |
|---|---|
| The authentication check of the server rewrite handler, over proxying a 2 KB POST without Ruby | 25,276 (23,305) |
| Routing by `model` with `JSON.parse` of a 2 KB body, over the same proxying | 85,228 (82,097) |

[Agent proxy scenarios in the comparison](../test/README.md#agent-proxy-scenarios-in-the-comparison)
describes the scenarios.

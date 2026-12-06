# Relaying model API requests

**Development version.** This page describes ngx_mruby 3.x on the branch
`next`, which is not released: the current release is 2.7. The recipes
below run on `next` today, and CI checks them. The diagrams show the model API relay
that the v3 plan builds for v3.0.0, and say for each step whether it
runs today or which step of
[the plan](../proposals/v3-plan.md#agent-proxy-the-v30-use-case) adds it.

This AI gateway configuration places nginx between an AI application and
the model API it calls. It covers model API traffic, not MCP tool calls or
A2A communication between agents. Ruby decides per request: whether the
client key is known, which upstream and which provider credential the
request gets, and the key that `limit_conn` counts. nginx moves
the bytes: it reads the request, relays the response of the provider as it
arrives, and enforces the limits of its own modules. The proxy passes the
Anthropic Messages API (`/v1/messages`) and the OpenAI Responses API
(`/v1/responses`) through, with their streamed responses (server-sent
events); it does not translate between them.

## Implementation status and the v3 target

The completed v3 design is the destination described by the diagrams below.
Use this status vocabulary when implementing from this page. `implemented`
means present on `next`, not released in 2.7. `planned` means the agreed plan
names the work, not that an API or executable example is available.
`under-design` is reserved for unresolved details; no proposal becomes an
implemented contract merely because it appears in documentation.

### Implemented on next: request policy

Client-key checks, a per-key concurrent-request limit, model routing and
credential replacement are implemented. The [local trial](../../examples/start/README.md#model-routing)
lets you exercise routing and key replacement; the complete recipes below
are checked by [`agent_proxy.rb`](../../test/t/cases/agent_proxy.rb).

### Implemented on next: streamed relay

The integration case checks byte-for-byte Messages/Responses relay and
upstream-error passthrough against mock upstreams. This is not a claim of
real-provider interoperability or conversion between API formats.

### Implemented on next: first-byte deadline

[`mruby_upstream_first_byte_timeout`](../directives/README.md#mruby_upstream_first_byte_timeout)
bounds the wait for the header of a provider's response, apart from
`proxy_read_timeout`, which a stream needs longer than its longest pause.
In the location of a recipe below, which names its upstream block by a
variable, it reads:

```nginx
location = /v1/messages {
    mruby_upstream_first_byte_timeout 20s;
    proxy_read_timeout 600s;
    # the handlers and the proxy_pass of the recipe
}
```

A provider that accepts the request and sends nothing is given up after 20
seconds, and the client gets 504. A stream that has begun may pause for up to
600 seconds. With `proxy_next_upstream timeout non_idempotent`, nginx sends
the request to the next server of the block instead; a POST that the first
provider has begun to work on is then worked on twice.
[`upstream_first_byte_timeout.rb`](../../test/t/cases/upstream_first_byte_timeout.rb)
checks the directive against servers that answer late, in parts or never,
not with the recipes below.

### Implemented on next: usage from the event stream

[`mruby_output_event_filter`](../directives/README.md#mruby_output_event_filter-and-mruby_output_event_filter_code)
frames the provider's stream in C and runs Ruby once for each event that
`events=` lists, after nginx's next filter took its bytes; the bytes go on
to the client unchanged. In that code, `Nginx::Filter::Event#json` reads
the usage of `message_start` and `message_delta`, or of the terminal
`response.*` event, and the variables `$mruby_event_count`,
`$mruby_event_last` and `$mruby_event_first_time` give `access_log` the
filter's counts without Ruby. [`event_filter.rb`](../../test/t/cases/event_filter.rb)
checks it against Messages and Responses streams of a mock; the directive
reference has a location that logs the output tokens.

### Planned: shared usage accounting

Charging the counters of a key in the shared dictionary when a response
ends or is cut belongs to plan step 7e. The diagrams below show its
intended position, not APIs that can already be copied into an
application.

### Planned: provider transport policy

Provider-specific Host/SNI, fallback policy and reference-proxy transport
boundaries belong to step 7e. See the request and endpoint diagrams below
and the [v3 plan](../proposals/v3-plan.md#agent-proxy-the-v30-use-case).

The stable 2.7 documentation describes current behavior. Planned v3 APIs
must not be copied into a 2.7 configuration. A future API example is not
runnable evidence until its implementation and corresponding tests land.

## Recipes that run today

The configuration below serves both APIs with the same recipes. In front
of a mock of the two APIs, which the test client starts on ports 12372 and
12373 (`test/soak/mock_llm.rb`):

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
  403.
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

## The request in v3.0

```diagram
agent-proxy-request
label: development
caption: The steps of a request through the model API relay planned for v3.0, each with whether it runs today or which step of the v3 plan adds it.
source: docs/proposals/v3-plan.md 412-452 563-581
source: test/conf/conf.d/60-agent-proxy.conf 14-111
at: 96d2dc9a9 2026-11-30
leg-now: Today: on `next`, checked by `agent_proxy.rb`
leg-later: Steps 7b to 7e: later steps of the v3 plan
key: Today: the server rewrite handler checks the client key; an unknown key gets 401 with a JSON body
limit: Today: `limit_conn` per client key; a second stream of the key gets 429
route: Today: the access handler routes by the `model` of the body and swaps the credential; 403 for an unknown model
budget: Steps 7b and 7e: the token and money budgets of the key in a shared dictionary; `body_json` reads the `model` in C
upstream: Today: `proxy_pass` relays the request to the chosen upstream with the provider's credential
overloaded: Today: an upstream 529 reaches the client with its body
fallback: Step 7e: the reference proxy sets Host and SNI per provider, and sends a 529 to another provider with `error_page 529 = @name`
```

## The streamed response in v3.0

```diagram
agent-proxy-stream
label: development
caption: How the model API relay planned for v3.0 relays a streamed response and charges its usage, each step with whether it runs today or which step of the v3 plan adds it.
source: docs/proposals/v3-plan.md 412-452 563-581
source: test/conf/conf.d/60-agent-proxy.conf 44-55
at: 96d2dc9a9 2026-11-30
leg-now: Today: on `next`, checked by the case that the step names
leg-later: Steps 7b to 7e: later steps of the v3 plan
deadline: Today: the first-byte deadline gives up a provider that sends no header; `upstream_first_byte_timeout.rb` checks it
relay: Today: nginx relays the events of the provider byte for byte as they arrive; `agent_proxy.rb` checks it
frame: Today: the event filter frames the events in C and calls Ruby once per listed event; `event_filter.rb` checks it
usage: Today: Ruby reads the usage from `message_start` and `message_delta`, or from the terminal `response.*` event; `event_filter.rb` checks it
charge: Step 7e: the counters of the shared dictionary are charged when the response ends or is cut
log: Today: the mruby log handlers run before `access_log`; `log_before_access_log.rb` checks it
cost: Step 7e: `access_log` logs the cost and the tokens that the log handler computes
```

## The endpoints in v3.0

```diagram
agent-proxy-endpoints
label: development
caption: What the model API relay planned for v3.0 answers itself, what it passes through and what it refuses, as a list of the kinds of request, each with whether it runs today or which step of the v3 plan adds it.
source: docs/proposals/v3-plan.md 429-452
source: test/conf/conf.d/60-agent-proxy.conf 93-110
at: 96d2dc9a9 2026-11-30
leg-now: Today: on `next`, checked by `agent_proxy.rb`
leg-later: Steps 7b to 7e: later steps of the v3 plan
own-errors: Today: the proxy answers 401 and 429 itself with JSON bodies, and 403 with nginx's error page
models: Step 7e: `GET /v1/models` from the client's model allowlist, and 504 after the first-byte deadline
pass: Today: `POST /v1/messages` and `POST /v1/responses` with their streams pass through unchanged
upstream-errors: Today: an error of the upstream reaches the client with its body
upgrade: Step 7e: the reference proxy refuses `Upgrade`, the WebSocket transport of the Responses API
```

The plan of this model API relay, its protocol scope and the order of its steps
are in
[Agent proxy: the v3.0 use case](../proposals/v3-plan.md#agent-proxy-the-v30-use-case)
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

# Reference agent proxy

Status: designed and implemented on 2026-12-06 in
[#933](https://github.com/matsumotory/ngx_mruby/pull/933) for part (e) of
step 7 of [the plan](../v3-plan.md) (section 6): the reference agent proxy
and its how-to, on parts (a), (b) and (c). The proxy is
[`examples/agent-proxy/`](../../../examples/agent-proxy/README.md), and the
how-to is [the guide](../../guides/agent-proxy.md). This document keeps the
reasons for the choices and the measurements.

## 1. What it is for

The features of parts (a) to (c) of step 7 (the shared dictionary, the JSON
body read, the SSE event filter, the first-byte deadline) were each tested
alone. The reference proxy puts them together in one configuration that an
operator can start, read and copy:

- the demonstration of the use case of v3.0 (section 7, item 13 of the
  plan): an AI gateway for the Anthropic Messages API and the OpenAI
  Responses API, with the client's key checked, the model of the body
  routed to a provider, the provider's credential put in place of the
  client's, usage read from the stream and charged to the key, and a 529 of
  one provider sent on to another;
- the configuration that the end-to-end scenarios of the performance
  comparison and of the soak test measure (section 8 of the plan: "the
  reference proxy end to end (2 KB body, 50-event stream) is recorded");
- the place where the settings of Claude Code and Codex are written down,
  from their current documentation.

## 2. The files

| File | What it holds |
|---|---|
| `nginx.conf` | the `http {}` block: the dictionary, the variables, the log format, two upstream blocks, the locations |
| `proxy.rb` | `module AgentProxy`, read once by `mruby_init`: the handlers that `nginx.conf` calls |
| `tables.rb` | the keys, the models with their prices and fallbacks, the providers with their credentials, read by `mruby_init_worker` |
| `compose.yaml` | nginx and two mock providers (`test/soak/mock_llm.rb` on 9001 and 9002), all from the image of `examples/start/Dockerfile` |
| `team.conf`, `trial.conf`, `message.json` | the curl settings and the request body of the README's commands |
| `README.md` | the commands, their expected output, and the files as they run |

The code is in files that nginx reads, not in `_code` strings of
`nginx.conf`, so that the README can show it as Ruby and the tests can run
the same files. The handlers in `nginx.conf` are one call each.

## 3. The request

1. The access handler of `/v1/messages` and `/v1/responses`
   (`AgentProxy.admit`) refuses `Upgrade` with 400 (the WebSocket transport
   of the Responses API; section 7, item 13 of the plan), finds the key in
   `Authorization: Bearer` or `x-api-key` (401 when it is unknown), reads
   `model` with `r.body_json('model')` (400 for a body that is not valid
   JSON, has no `model` or repeats it), checks that the key may use the
   model on the API of the path (403), and checks the key's tokens and money
   in the shared dictionary against its budget (429 with `retry-after`).
2. `AgentProxy.route` assigns the variables that `proxy_pass` and
   `proxy_set_header` read: the upstream block, `Host`, and the provider's
   `x-api-key` or `Authorization`. `proxy_set_header` with an empty value
   sends no header, so the client's credential never reaches the provider.
3. `proxy_pass` with `proxy_buffering off` relays the stream as it arrives.
   The event filter (`mruby_output_event_filter_code` with the events that
   carry usage) keeps the usage in the request's store; it reads only, and
   every byte goes on unchanged.
4. On `/v1/messages`, `proxy_intercept_errors on` and
   `error_page 529 = @fallback` send a 529 of the provider to the named
   location, whose access handler (`AgentProxy.fall_back`) routes the same
   request to the fallback provider of the model. nginx sends the body again,
   also from its temporary file. Any other status of the provider reaches the
   client with its body.
5. The log handler (`AgentProxy.charge`) runs before `access_log` (Pillar B,
   #770): it charges the tokens and the price to the key's counters with
   `incr` and a TTL of one budget period, and assigns the variables of the
   log line.

The client, the model and the provider are assigned as soon as they are
known (steps 1 and 2), not in the log handler, so that a module that reads
variables earlier, such as the span attributes of `ngx_otel_module`, sees
the same values as the log line. `mruby_variable` keeps them across the
internal redirect to `@fallback`.

`GET /v1/models` is a content handler that lists the key's models in the
form of the Anthropic Models API, which Claude Code reads for its model
picker (section 6). Every other path gets 404 in the error format of the
Messages API.

## 4. Providers and TLS

The example's `nginx.conf` has no `proxy_ssl_*` line. `examples/start/Dockerfile`,
which all examples share, builds nginx without `--with-http_ssl_module`,
and nginx refuses those directives without it. The README's "Real
providers" gives the lines for https (`proxy_ssl_server_name`,
`proxy_ssl_name $agent_upstream_host`, the check of the certificate) and
the build option.

The test runs the same files with the first two of those lines, and sends
provider b's requests over https to a TLS server of the test configuration,
which reports the server name and `Host` it got. So the path that a real
provider takes (Host and SNI from the variable of the route) is tested,
while the example stays on the image that the other examples use.

## 5. Usage and budgets

- Usage comes from the events of a stream: `message_start` and
  `message_delta` of the Messages API, the terminal `response.*` event of
  the Responses API. A response without a stream goes through and is not
  charged; the README says so. Charging it would need the body filter on a
  response of known length, a second path for an answer that clients rarely
  ask for (Claude Code and Codex stream).
- The budget is checked before a request and charged after it, so the
  requests in flight when a key reaches its budget all finish, and a key
  can end above its budget by those requests. A reservation at admission
  would need an estimate of the output tokens before the response.
- The counters are in one host's shared dictionary, as item 16 of section 7
  of the plan decided until part (d) (budgets shared across hosts) lands.
  Both workers read and write the same counters; the test checks that both
  refuse a key over its budget.
- The keys and prices are in `tables.rb`, read when a worker starts. A
  reload reads them again. Refreshing them without a reload needs the
  worker timers of part (d).

## 6. Clients

The guide gives the settings of Claude Code and Codex, read from their
documentation on 2026-12-06 (the PR lists the URLs):

- Claude Code sends Messages requests to `ANTHROPIC_BASE_URL` with
  `?beta=true`, its credential in `Authorization` and `x-api-key`, and,
  with `CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY=1`, reads
  `GET /v1/models?limit=1000` without following a redirect and keeps the
  ids that contain `claude` or `anthropic`. `count_tokens` is optional, and
  a `retry-after` above 60 seconds is shown at once as an error. The proxy
  answers 404 for `count_tokens` and a budget's `retry-after` of 3600, which
  ends the request instead of a retry.
- Codex reaches a custom provider through `base_url` and `env_key` in
  `config.toml`, sends `POST {base_url}/responses` with the key as
  `Authorization: Bearer`, uses HTTP unless `supports_websockets` is set,
  and lists models with `GET {base_url}/models?client_version=`, in a form
  of its own that the proxy does not serve.

Neither client has been run against the proxy. Section 8 of the plan asks
for that before the documentation names them as supported clients; the
guide says that the settings follow the documentation and were not tried.

## 7. Traces

`ngx_otel_module` exports a span per request over OTLP/gRPC, configured in
`nginx.conf`. The guide shows the configuration with the variables of the
proxy as span attributes. The example and its CI job do not load it: the
module is built with CMake against the same nginx source and needs gRPC,
protobuf, c-ares and re2, which would add a second build and a collector
container to the example. The guide says that the order of the attributes
with the handlers was not tried.

## 8. Measurement

Measured on 2026-12-06 with the performance comparison (`sh
test/perf/compare.sh`, "Reference agent proxy scenario in the comparison"
in `docs/test/README.md`): the base `next` at `e3264b676` and the head of
the PR, nginx 1.31.8, Ubuntu 22.04 (gcc 11, valgrind 3.18.1) in a container
on aarch64, `PERF_N=20000`. The PR changes no input of the binary, so base
and head build the same nginx and both run the example of the head; every
scenario of the run was `ok`, within -0.07% and +0.01%.

| Scenario | Ir/req | without GC | without GC and missed constant lookups | Ruby runs per request |
|---|---|---|---|---|
| `proxy_stream_plain_50` (no Ruby) | 54065 | 54065 | 54065 | 0 |
| `event_filter_50` (the event filter alone) | 157504 | 145743 | 145743 | 3.00 |
| `reference_stream_50` | 249813 | 217237 | 216812 | 5.00 |

- The proxy adds 162,747 Ir per request to the same stream without Ruby
  (216812 - 54065), 13.7 H with the 11,856 Ir of `hello` that section 8 of
  the plan uses as H. Of that, 91,678 Ir is the event filter of
  `event_filter_50` (145743 - 54065): the scan of the 55 events in C and
  two Ruby runs that read the usage. The other 71,069 Ir (6.0 H) are the
  access handler (the key, `body_json('model')` of the 2 KB body, two
  dictionary reads of the budget, four variables of the route), the log
  handler (two `incr` with a TTL, three variables), and the five other
  event names of `events=`.
- Ruby runs five times per request: the access handler, the event filter
  for `message_start` and `message_delta`, the log handler, and the second
  entry of `ngx_mrb_start_fiber` that callgrind records once per request on
  aarch64 ("SSE event filter scenarios in the comparison" says why).
- Two constant lookups per request miss the cache (`const_misses` 2.00,
  425 Ir), the same in base and head.
- 13.0% of the instructions are the GC, against 7.5% in `event_filter_50`,
  which has no access or log handler. Which objects of the handlers cost
  it was not profiled.
- The target of the plan for the proxy end to end is set from the sum of
  its parts once they are measured (section 8 of the plan); this is the
  first number of that sum.

## 9. Tests

- `test/t/cases/agent_reference.rb` with the mode `agent_reference` of
  `test/t/cases/_workers.rb` (`test/conf/workers/agent_reference.conf`,
  ports 18180 and 18185, mocks on 12372 and 12373): nginx with two workers
  runs `proxy.rb`, `tables.rb` and the `http {}` block of the example's
  `nginx.conf`, with the paths, the ports and the https lines of the README
  replaced. Each replaced text must be there exactly once, so a change of
  the example that the test would silently skip fails the test. The
  requests: the model lists of two keys and of none, a Messages stream
  compared byte for byte with what the mock sent, an answer without a
  stream, a Responses stream to provider b over https with its Host and
  server name, a 529 with a body of 2 MB (in nginx's temporary file) sent
  to provider b and charged there, another error of the provider passed on
  unchanged, the proxy's own 400, 401, 403 and 404 in the format of each
  API, and a key over its budget refused with 429 and `retry-after` by both
  workers. The access log line of every request is compared field by field.
- `examples/check_example.py` runs the README's commands in `compose.yaml`
  and compares their output, locally and in the `examples` workflow, where
  the example is a second job of the matrix (about 2 minutes on 2026-12-06,
  at the same time as the job of `examples/start`).
- The performance comparison and the soak test: `reference_stream_50`
  (section 8).
- `test/ci/changes.sh` classifies the example's `nginx.conf`, `proxy.rb` and
  `tables.rb` as tests, soak and perf inputs, so that a change of the
  example runs the suite and the measurement.

## 10. What was not chosen

- Copying the example into the test configuration: the copy and the example
  would drift apart. The test reads the example's files and replaces a list
  of texts, each of which must be there once.
- The mock providers in the nginx container's process list, started by a
  script: separate services with `network_mode: "service:nginx"` keep the
  addresses at 127.0.0.1 and give each its own health check and log.
- Charging a response without a stream: section 5.
- A TLS build of the example image: section 4.
- `ngx_otel_module` in the example and in CI: section 7.
- A Codex model list at `/v1/models`: Codex and Claude Code read different
  forms from the same path. The proxy serves the form of Claude Code, which
  the plan names (the gateway model discovery), and Codex works without it
  with the model of its configuration.

# Reference agent proxy

One local endpoint for agent clients, in front of three providers:
nginx with ngx_mruby checks the client's key, the model and the key's budget,
sends the request to the provider of the model with the provider's own
credential, relays the response as it arrives, reads the token usage from
the stream or from an answer without a stream, the tokens of prompt caching
included, and charges it to the key.
When the provider of a Claude model answers 529 (overloaded), the request
goes to another provider of the Messages API. Each request leaves one JSON
line in the access log.

The three providers are mocks (`test/soak/mock_llm.rb` of this
repository): the proxy sends the Anthropic Messages API to provider A and,
when A is overloaded, to provider C, and the OpenAI Responses API to
provider B. They count tokens from the size of the request and send fixed
text. No provider account, API key or network
access to a provider is needed, and nothing here calls a model.

This is an example of the **v3 development branch `next`**. The keys, the
budgets and the prices in `tables.rb` are public demonstration values. Do
not expose this configuration as a service that others can reach. To
offer a proxy like this one to people outside your organization, you need
the agreement or the approval of each provider: see
[the providers' terms](../../docs/guides/agent-proxy.md#the-providers-terms-for-a-proxy-like-this-one)
in the agent proxy guide. The [guide](../../docs/guides/agent-proxy.md)
also describes how to point Claude Code and Codex at a proxy like this
one, and how to trace requests with OpenTelemetry.

On 2026-12-07, Claude Code 2.1.221 and Codex CLI 0.174.0 were run through
this proxy, with the Anthropic API and the OpenAI API as its providers
("Real providers" below). That run found the two defects that this
version fixes: the example did not count the tokens of prompt caching,
and it did not read the events of a stream that the provider compressed.
On 2026-12-08 the fixed version was run the same way with both clients
and curl: every stream arrived uncompressed and was charged, and the
prompt-cache tokens were charged as the clients' own records show them
(cache reads of the Responses API were not seen from a real client; the
tests check them with the mock).

## Before you start

You need Docker with the Compose plugin (`docker compose`), git, curl and a
network connection. The first run builds nginx and mruby from this checkout
with `examples/start/Dockerfile`; it downloads nginx from nginx.org and the
gems pinned by `build_config.rb.lock` from GitHub. The three mocks run with
the Ruby of the same image.

[`compose.yaml`](compose.yaml) publishes port 8080 only on `127.0.0.1`. The
mocks listen on `127.0.0.1:9001` (A), `127.0.0.1:9002` (B) and
`127.0.0.1:9003` (C) in the network of the nginx container and are not
published to the host.

## Start the proxy

```console
$ git clone --depth 1 --branch next https://github.com/matsumotory/ngx_mruby.git
$ cd ngx_mruby/examples/agent-proxy
$ docker compose up --build --wait
```

`--wait` returns when nginx answers `GET /v1/models` and the three mocks
accept connections. Keep `examples/agent-proxy` as the working directory for every
command on this page. `team.conf` gives curl the JSON content type and the
key of the client `team`; `trial.conf` that of the client `trial`.

## List the models of a key

With `CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY=1`, Claude Code asks a
gateway for `GET /v1/models` to find the models it may offer (see the
[agent proxy guide](../../docs/guides/agent-proxy.md#connect-claude-code)
for when it does). The proxy answers with the models that `tables.rb`
allows for the key, in the format of the Anthropic Models API:

```console
$ curl -K team.conf localhost:8080/v1/models
{"data":[{"type":"model","id":"mock-claude-large","display_name":"Mock Claude Large","created_at":"2026-12-01T00:00:00Z"},{"type":"model","id":"mock-claude-small","display_name":"Mock Claude Small","created_at":"2026-12-01T00:00:00Z"},{"type":"model","id":"mock-gpt","display_name":"Mock GPT","created_at":"2026-12-01T00:00:00Z"}],"has_more":false,"first_id":"mock-claude-large","last_id":"mock-gpt"}
```

## Stream a response of the Messages API

`message.json` asks `mock-claude-large` for a stream. The header
`x-mock-events: 2` tells the mock to send two text events; the proxy sends
every request header on to the provider except the client's key and
`Accept-Encoding`. The stream reaches the client as the provider sent it:

```console
$ curl -K team.conf localhost:8080/v1/messages -H 'x-request-id: req-1' -H 'x-mock-events: 2' --data-binary @message.json
event: message_start
data: {"type":"message_start","message":{"id":"msg_mock","type":"message","role":"assistant","model":"mock-claude-large","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":31,"output_tokens":1}}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hello "}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hello "}}

event: content_block_stop
data: {"type":"content_block_stop","index":0}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":2}}

event: message_stop
data: {"type":"message_stop"}
```

While the stream passes, the event filter of `nginx.conf` hands
`message_start` and `message_delta` to `AgentProxy.read_usage`, which keeps
their usage. At the end of the request, the log handler
`AgentProxy.charge` adds the tokens and their price to the counters of
the key, and the access log writes the line of the request. This model
costs $3 per million input tokens and $15 per million output tokens, so
the request costs 31 × 3 + 2 × 15 millionths of a dollar:

```console
$ docker compose logs --no-log-prefix nginx | grep '"req-1"'
{"id":"req-1","client":"team","model":"mock-claude-large","provider":"a","status":200,"upstream_status":"200","input_tokens":"31","output_tokens":"2","micro_usd":"123"}
```

Claude Code and Codex use prompt caching: the provider reports the tokens
that it wrote to its cache and those that it read from it apart from the
other input tokens, and prices them differently. The headers
`x-mock-cache-write` and `x-mock-cache-read` make the mock report 200
written and 1000 read. The log line counts all 1231 input tokens, and the
price adds 200 × 3.75 + 1000 × 0.3 millionths of a dollar for them, with
the cache prices of the model in `tables.rb`:

```console
$ curl -K team.conf localhost:8080/v1/messages -H 'x-request-id: req-cache' -H 'x-mock-events: 2' -H 'x-mock-cache-write: 200' -H 'x-mock-cache-read: 1000' --data-binary @message.json -o /dev/null -w '%{http_code}\n'
200
$ docker compose logs --no-log-prefix nginx | grep '"req-cache"'
{"id":"req-cache","client":"team","model":"mock-claude-large","provider":"a","status":200,"upstream_status":"200","input_tokens":"1231","output_tokens":"2","micro_usd":"1173"}
```

Without `"stream": true`, the provider answers with one JSON object. The body
reader of `nginx.conf` keeps a copy of the response while it passes, and at
its end `AgentProxy.read_answer` reads the usage from it. The request is
charged like a stream, here 27 × 3 + 6 × 15 millionths of a dollar:

```console
$ curl -K team.conf localhost:8080/v1/messages -H 'x-request-id: req-answer' -d '{"model": "mock-claude-large", "max_tokens": 1024, "messages": [{"role": "user", "content": "Say hello."}]}'
{"id":"msg_mock","type":"message","role":"assistant","model":"mock-claude-large","content":[{"type":"text","text":"Hello from the mock LLM."}],"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":27,"output_tokens":6}}
$ docker compose logs --no-log-prefix nginx | grep '"req-answer"'
{"id":"req-answer","client":"team","model":"mock-claude-large","provider":"a","status":200,"upstream_status":"200","input_tokens":"27","output_tokens":"6","micro_usd":"171"}
```

The provider got its own key, not the client's. The mock answers with the
port it listens on and the credential it received:

```console
$ curl -K team.conf localhost:8080/v1/messages -H 'x-mock-events: 2' --data-binary @message.json -o /dev/null -D - | grep -i '^x-mock-' | tr -d '\r'
x-mock-port: 9001
x-mock-x-api-key: local-upstream-a
```

## Stream a response of the Responses API

Codex sends the Responses API to `/v1/responses`. `mock-gpt` is a model of
provider B, which gets its credential in `Authorization`, as the OpenAI API
reads it. The event filter reads the usage of the last event,
`response.completed`:

```console
$ curl -K team.conf localhost:8080/v1/responses -H 'x-request-id: req-2' -H 'x-mock-events: 2' -d '{"model": "mock-gpt", "stream": true, "input": "Say hello."}' -o /dev/null -D - | grep -i '^x-mock-' | tr -d '\r'
x-mock-port: 9002
x-mock-authorization: Bearer local-upstream-b
$ docker compose logs --no-log-prefix nginx | grep '"req-2"'
{"id":"req-2","client":"team","model":"mock-gpt","provider":"b","status":200,"upstream_status":"200","input_tokens":"15","output_tokens":"2","micro_usd":"46"}
```

A key may have a credential of its own for a provider (`credentials` in
`tables.rb`), which the proxy sends in place of the provider's, such as a
project key for each member of an organization. `trial` has one for B:

```console
$ curl -K trial.conf localhost:8080/v1/responses -H 'x-mock-events: 2' -d '{"model": "mock-gpt", "stream": true, "input": "Say hello."}' -o /dev/null -D - | grep -i '^x-mock-' | tr -d '\r'
x-mock-port: 9002
x-mock-authorization: Bearer local-upstream-b-trial
```

## Requests that the proxy answers itself

A request without a known key gets 401, a model that the key may not use,
or that is not on the path of its API, gets 403, a method other than `POST`
gets 405, and a body that is not JSON with one `model` gets 400. A request
of the Responses API with `"background": true` gets 400 as well: the
provider answers it before the work is done, without the usage, so the
proxy could not charge it. The proxy writes these errors in the format of
the API of the path, so that the client shows the message; errors of the
providers reach the client unchanged.

```console
$ curl -sS localhost:8080/v1/messages --data-binary @message.json -w '\n%{http_code}\n'
{"type":"error","error":{"type":"authentication_error","message":"invalid API key"}}
401
$ curl -K trial.conf localhost:8080/v1/messages --data-binary @message.json -w '\n%{http_code}\n'
{"type":"error","error":{"type":"permission_error","message":"this key may not use the model on /v1/messages"}}
403
$ curl -K team.conf localhost:8080/v1/messages -d '{"model":' -w '\n%{http_code}\n'
{"type":"error","error":{"type":"invalid_request_error","message":"the request body is not valid JSON with one model"}}
400
$ curl -K team.conf localhost:8080/v1/responses -d '{"model": "mock-gpt", "background": true, "input": "Say hello."}' -w '\n%{http_code}\n'
{"error":{"message":"background responses are not supported","type":"invalid_request_error","param":null,"code":null}}
400
```

## A key over its budget

The key of `trial` may use 200 tokens an hour, with `mock-claude-small` on
the Messages API and `mock-gpt` on the Responses API. The proxy checks the
counters of the key before it sends a request on, and charges the usage
after the response, so one request may go above the budget: after the 17
tokens of the request above, this one uses 12 input and 200 output
tokens. The counters are in the shared dictionary
`agent_usage`, which both worker processes of nginx read and write.

```console
$ curl -K trial.conf localhost:8080/v1/messages -H 'x-request-id: req-3' -H 'x-mock-events: 200' -d '{"model": "mock-claude-small", "stream": true}' -o /dev/null -w '%{http_code}\n'
200
$ docker compose logs --no-log-prefix nginx | grep '"req-3"'
{"id":"req-3","client":"trial","model":"mock-claude-small","provider":"a","status":200,"upstream_status":"200","input_tokens":"12","output_tokens":"200","micro_usd":"1012"}
```

The next request of the key gets 429, with `retry-after` set to the period
of the budget in seconds. The counters start again an hour after the first
charge, or when nginx restarts.

```console
$ curl -K trial.conf localhost:8080/v1/messages -d '{"model": "mock-claude-small", "stream": true}' -w '\n%{http_code} %header{retry-after}\n'
{"type":"error","error":{"type":"rate_limit_error","message":"the budget of this key is used up"}}
429 3600
```

The budget counts the requests of both APIs, so the key's Responses
request gets 429 as well, in the error format of that API:

```console
$ curl -K trial.conf localhost:8080/v1/responses -d '{"model": "mock-gpt", "stream": true, "input": "Say hello."}' -w '\n%{http_code}\n'
{"error":{"message":"the budget of this key is used up","type":"rate_limit_error","param":null,"code":null}}
429
```

## Fall back when a provider is overloaded

Start provider A again with `--status 529`, so that it answers every request
with 529 (overloaded). `--no-deps` keeps nginx and the other mocks running:
provider A shares the network of the nginx container, and without the
option some versions of Compose create the nginx container again, which
leaves providers B and C in the network of the old one.

```console
$ PROVIDER_A_OPTIONS='--status 529' docker compose up -d --wait --no-deps provider-a
```

`proxy_intercept_errors on` and `error_page 529 = @fallback` send the request
to the named location `@fallback` before anything reaches the client.
There `AgentProxy.fall_back` routes it to the fallback provider of the
model in `tables.rb`, C, another provider of the Messages API, with C's
credential. nginx sends the same request body again. The client gets C's
stream, and `$upstream_status` shows both answers:

```console
$ curl -K team.conf localhost:8080/v1/messages -H 'x-request-id: req-4' -H 'x-mock-events: 2' --data-binary @message.json -o /dev/null -D - | grep -i '^x-mock-' | tr -d '\r'
x-mock-port: 9003
x-mock-x-api-key: local-upstream-c
$ docker compose logs --no-log-prefix nginx | grep '"req-4"'
{"id":"req-4","client":"team","model":"mock-claude-large","provider":"c","status":200,"upstream_status":"529 : 200","input_tokens":"31","output_tokens":"2","micro_usd":"123"}
```

Start provider A again without the option:

```console
$ docker compose up -d --wait --no-deps provider-a
```

## The largest request

`client_max_body_size 128m` takes the largest request of the Messages API,
128 MB on the API of Anthropic itself (32 MB before 2026-10-28;
[request size limits](https://platform.claude.com/docs/en/api/errors#request-size-limits),
read on 2026-12-26). nginx answers 413 to a larger one. The memory of a
worker hardly grows with the size of a request, but a large one takes disk
and time. Medians of five runs with one worker (the image of v3.0.0-rc.5
with nginx 1.31.11, linux/arm64, 2 CPUs), with a small request sent again
and again beside the large one:

| Request | Largest memory of the worker | Longest wait of the small request |
|---|---|---|
| 32 MiB, images in base64 | 7 MB | 30 ms |
| 32 MiB, many small values | 7 MB | 85 ms |
| 128 MiB, images in base64 | 7 MB | 122 ms |
| 128 MiB, many small values | 7 MB | 401 ms |
| 4 of 128 MiB at the same time, many small values | 10 MB | 749 ms |

- Time: `body_json` checks the whole body as JSON, and the worker answers no
  other request meanwhile. A body of many small values takes the longest.
- Disk: a body above `client_body_buffer_size` stays in a temporary file of
  nginx (`client_body_temp_path`) until the request ends. nginx writes the
  body before `proxy.rb` checks the key, so a request with an unknown key
  takes the disk as well.

When your clients send no request of that size, set `client_max_body_size`
in `nginx.conf` lower, for example to `32m`. For clients that you do not
know, `limit_conn` of nginx limits the requests that one address has open at
the same time.

## What the example leaves out

- A response whose usage the proxy cannot read is charged by an estimate:
  - A stream that ends before the event with its usage, as the client closes
    the connection or the provider fails, or whose last event has no usage, as
    `response.failed`, or is longer than 4 MB (`max_size` of the event
    filter): one output token for each event that passed.
  - An answer without a stream that is longer than 4 MB (`max_size` of the
    body reader), that ends early or that has no usage: one output token for
    each four bytes that the provider sent.
  - A stream or an answer that the provider compressed although the proxy did
    not ask for it: one output token for each byte that the provider sent.
  - A request that the provider got and did not answer, as the client closed
    the connection before the response, or the provider sent no response
    header in time (504) or closed the connection before it (502): its input
    tokens.

  The input tokens are those that the stream reported, or one for each four
  bytes of the request. An event can hold several tokens, so the provider may
  count more. A request that the provider answers with an error is not
  charged.
- The estimate of an answer longer than 4 MB is more than a million output
  tokens, which can use up the budget of a key at once. For models that
  return large data in an answer, such as images, raise `max_size` of the
  body reader above the size of the answers.
- The body reader keeps a copy of each response, a stream included, until
  its end, up to `max_size` (4 MB) in the memory of the worker.
- The proxy asks the providers for uncompressed responses (it clears
  `Accept-Encoding`), so that the event filter and the body reader can read
  them, and the clients get them uncompressed too.
- The token budget counts every input token, cache reads included.
- Each model has one price for each kind of token: prices that depend on
  the length of the prompt or on the processing tier are not expressed.
- The price of a request is rounded up to a whole millionth of a dollar.
- The budget is checked before a request and charged after it, so the
  requests that are in flight when a key reaches its budget all finish.
- Only `/v1/messages`, `/v1/responses` and `GET /v1/models` are proxied;
  every other path gets 404, `/v1/messages/count_tokens` included.
- A request to upgrade to WebSocket gets 400: the proxy relays the
  Responses API over HTTP only.
- A background response of the Responses API (`"background": true`) gets 400.
- The keys and prices are in `tables.rb`, which nginx reads when it starts.
  A model of `tables.rb` without its five prices stops the workers at the
  start, with the model in the error log. A `tables.rb` copied from
  3.0.0-beta.1 has no such check; the proxy answers the requests of its
  models with 500 and names the model in the error log.

## Real providers

These steps send the requests to the billed model APIs of the providers,
with API keys of your own organization. Read
[the providers' terms](../../docs/guides/agent-proxy.md#the-providers-terms-for-a-proxy-like-this-one)
first. Keep the provider keys out of the files of the repository.

1. In `compose.yaml`, remove the three mock services, and mount the
   directory of the provider keys, read-only and outside the checkout, in
   the `nginx` service:

   ```yaml
   volumes:
     - .:/example:ro
     - /path/to/provider-keys:/secrets:ro
   ```

2. In `nginx.conf`, point the upstream blocks at the providers
   (`server api.anthropic.com:443;`, `server api.openai.com:443;`), and add,
   in the `server` block, the server name and the check of the certificate.
   Keep `proxy_set_header Accept-Encoding "";`: the proxy cannot read the
   usage of a compressed response.

   ```nginx
   proxy_ssl_server_name on;
   proxy_ssl_name $agent_upstream_host;
   proxy_ssl_verify on;
   proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
   ```

3. Read the keys in `proxy.rb`, which nginx runs in the master process
   (`mruby_init`) before the workers switch to the user of `nginx.conf`,
   and again on a reload. Each key is an API key of your own organization
   (an API key of the Claude Console, a project key of the OpenAI API),
   not the token of a subscription. At the end of `proxy.rb`:

   ```ruby
   module AgentProxy
     PROVIDER_KEYS = {
       'a' => File.open('/secrets/anthropic-api-key') { |f| f.read }.strip,
       'b' => File.open('/secrets/openai-api-key') { |f| f.read }.strip
     }
   end
   ```

   In `tables.rb`, give each provider `https://` in `upstream`, its host
   name in `host`, and its key:

   ```ruby
   PROVIDERS = {
     'a' => { 'upstream' => 'https://provider_a', 'host' => 'api.anthropic.com', 'x-api-key' => PROVIDER_KEYS['a'] },
     'b' => { 'upstream' => 'https://provider_b', 'host' => 'api.openai.com',
              'authorization' => 'Bearer ' + PROVIDER_KEYS['b'] }
   }
   ```

   `tables.rb` runs in each worker as the user of `nginx.conf`, so on Linux
   it cannot read a key file of mode 0600 that root owns; `proxy.rb` can.
   For the OpenAI API, give each member a project key of their own in the
   `credentials` of the member's key, read in `proxy.rb` the same way.
4. In `tables.rb`, replace the client keys of `KEYS`, which are public
   demonstration values, with keys of your own for each member, and set
   the `tokens` and `micro_usd` that each key may use in `BUDGET_PERIOD`;
   `team.conf` and `trial.conf` hold the demonstration keys too. List the
   models of the providers with their five prices, from the price page of
   each provider, in millionths of a dollar per million tokens.
5. In `tables.rb`, name as the `fallback` of a model only a provider that
   takes the same API and the same model, such as another endpoint of the
   Messages API of your organization in place of mock C, or remove the
   `fallback`, so that the client gets the 529. The fallback is for an
   overloaded provider (529) only, not for switching to the key of
   another organization to get around a rate limit.
6. The Anthropic API needs the header `anthropic-version`, which Claude
   Code sends and `team.conf` does not, and `message.json` names a mock
   model. For curl, send both, with `MODEL` a model of `tables.rb`:

   ```sh
   curl -K team.conf localhost:8080/v1/messages -H 'anthropic-version: 2023-06-01' \
     -d '{"model": "MODEL", "max_tokens": 64, "stream": true, "messages": [{"role": "user", "content": "Say hello."}]}'
   ```

7. Claude Code and Codex send no `x-request-id`, so the log line has the
   id that nginx generates for the request. Each provider puts its own id
   of the request in a response header.

The tests of this repository run `proxy.rb`, `tables.rb` and the `http {}`
block of `nginx.conf` with the first two lines of step 2, in front of a TLS
server (`test/t/cases/agent_reference.rb`).

## Stop the proxy

```console
$ docker compose down
```

`docker compose logs` shows the log of nginx and of the mocks when the
start or a request fails.

## The files that run

`nginx.conf` connects the handlers of `proxy.rb` to the locations, and
declares the shared dictionary, the variables and the log line.

```nginx title="nginx.conf"
# The reference agent proxy (README.md in this folder): nginx with ngx_mruby
# in front of three mock providers, which compose.yaml runs on
# 127.0.0.1:9001, 127.0.0.1:9002 and 127.0.0.1:9003 in the network of this
# container.
user nobody nogroup;
worker_processes 2;
error_log /dev/stderr notice;

events {
    worker_connections 1024;
}

http {
    # The code of the proxy, read once with the configuration, and the
    # tables of keys, models and providers, read by each worker.
    mruby_init /example/proxy.rb;
    mruby_init_worker /example/tables.rb;

    # The token and money counters of the keys, shared by the workers.
    mruby_shared_dict agent_usage 1m;

    # The variables that proxy.rb assigns for proxy_pass, proxy_set_header
    # and the log line.
    mruby_variable $agent_upstream;
    mruby_variable $agent_upstream_host;
    mruby_variable $agent_upstream_api_key;
    mruby_variable $agent_upstream_authorization;
    mruby_variable $agent_client "-";
    mruby_variable $agent_model "-";
    mruby_variable $agent_provider "-";
    mruby_variable $agent_input_tokens "-";
    mruby_variable $agent_output_tokens "-";
    mruby_variable $agent_micro_usd "-";

    # The id of the log line: the X-Request-Id of the client, or, when the
    # client sends none, as Claude Code and Codex do, the id that nginx
    # generates for the request (32 hexadecimal digits).
    map $http_x_request_id $agent_request_id {
        ""      $request_id;
        default $http_x_request_id;
    }

    log_format agent escape=json
        '{"id":"$agent_request_id","client":"$agent_client","model":"$agent_model",'
        '"provider":"$agent_provider","status":$status,"upstream_status":"$upstream_status",'
        '"input_tokens":"$agent_input_tokens","output_tokens":"$agent_output_tokens",'
        '"micro_usd":"$agent_micro_usd"}';
    access_log /dev/stdout agent;

    upstream provider_a {
        server 127.0.0.1:9001;
        keepalive 8;
    }

    upstream provider_b {
        server 127.0.0.1:9002;
        keepalive 8;
    }

    upstream provider_c {
        server 127.0.0.1:9003;
        keepalive 8;
    }

    server {
        listen 8080;

        # Request bodies up to the 128 MB of the Messages API. A body above
        # 1m goes to a temporary file, where body_json reads it and from
        # where proxy_pass sends it.
        client_max_body_size 128m;
        client_body_buffer_size 1m;

        # Read the usage of a stream from its events, or that of an answer
        # without a stream from its body, then charge it and write the log
        # line at the end of the request. They are given here so that they run
        # in @fallback as well. The body reader keeps a copy of each response,
        # up to max_size, in the memory of the worker until its end.
        mruby_output_event_filter_code 'AgentProxy.read_usage(Nginx::Request.new)'
            events=message_start,message_delta,response.completed,response.incomplete,response.failed
            max_size=4m;
        mruby_output_body_reader_code 'AgentProxy.read_answer(Nginx::Request.new)' max_size=4m;
        mruby_log_handler_code 'AgentProxy.charge(Nginx::Request.new)';

        # The provider gets its own credential in place of the client's, and
        # its own Host. Every other request header goes on unchanged, except
        # Accept-Encoding: the event filter and the body reader read the bytes
        # of the response as they arrive and do not decode Content-Encoding, so
        # the usage of a compressed response could only be estimated. The
        # clients get the response uncompressed as well. A provider on https
        # also needs its TLS server name and the check of its certificate
        # ("Real providers" in README.md).
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $agent_upstream_host;
        proxy_set_header x-api-key $agent_upstream_api_key;
        proxy_set_header Authorization $agent_upstream_authorization;
        proxy_set_header Accept-Encoding "";

        # Relay a stream as it arrives. A provider that sends no response
        # header within 60 s is given up (504); a stream may pause for up to
        # 600 s, above the 300 s that Claude Code waits for a byte.
        proxy_buffering off;
        mruby_upstream_first_byte_timeout 60s;
        proxy_read_timeout 600s;

        # $uri in the proxy_pass lines below is the path that nginx matched
        # and proxy.rb checked. Without it, the provider would get the path
        # as the client wrote it, such as /v1/files/../messages.
        location = /v1/messages {
            mruby_enable_read_request_body on;
            mruby_access_handler_code 'AgentProxy.admit(Nginx::Request.new)';
            # A 529 (overloaded) of the provider sends the request to the
            # fallback provider of its model. Every other status of the
            # provider reaches the client with its body.
            proxy_intercept_errors on;
            error_page 529 = @fallback;
            proxy_pass $agent_upstream$uri$is_args$args;
        }

        location = /v1/responses {
            mruby_enable_read_request_body on;
            mruby_access_handler_code 'AgentProxy.admit(Nginx::Request.new)';
            proxy_pass $agent_upstream$uri$is_args$args;
        }

        location @fallback {
            mruby_access_handler_code 'AgentProxy.fall_back(Nginx::Request.new)';
            proxy_pass $agent_upstream$uri$is_args$args;
        }

        location = /v1/models {
            mruby_content_handler_code 'AgentProxy.models(Nginx::Request.new)';
        }

        location / {
            mruby_content_handler_code 'AgentProxy.reject(Nginx::Request.new, 404, "not found")';
        }
    }
}
```

`proxy.rb` holds the methods that the handlers call. nginx runs it once
when it reads the configuration (`mruby_init`).

```ruby title="proxy.rb"
# The code of the reference agent proxy (README.md in this folder). nginx
# runs this file once while it reads the configuration (mruby_init in
# nginx.conf), and the handlers of nginx.conf call these methods. The keys,
# models and providers that they look up are in tables.rb.
module AgentProxy
  # The error types of the statuses that the proxy answers itself, in the
  # error format of the Messages API and of the Responses API.
  MESSAGES_ERROR_TYPES = { 400 => 'invalid_request_error', 401 => 'authentication_error', 403 => 'permission_error',
                           404 => 'not_found_error', 405 => 'invalid_request_error', 429 => 'rate_limit_error',
                           500 => 'api_error', 529 => 'overloaded_error' }
  RESPONSES_ERROR_TYPES = { 429 => 'rate_limit_error', 500 => 'server_error', 529 => 'server_error' }

  module_function

  # The client of the key in Authorization (Bearer) or in x-api-key, or nil.
  def client(r)
    auth = r.headers_in['Authorization'].to_s
    KEYS[auth.start_with?('Bearer ') ? auth[7..-1] : r.headers_in['x-api-key'].to_s]
  end

  # Answers the request with status and a JSON error body in the format of
  # the API of its path. The proxy forwards the errors of the providers
  # unchanged; these are its own.
  def reject(r, status, message, retry_after = nil)
    body = if r.uri == '/v1/responses'
             { 'error' => { 'message' => message, 'type' => RESPONSES_ERROR_TYPES[status] || 'invalid_request_error',
                            'param' => nil, 'code' => nil } }
           else
             { 'type' => 'error', 'error' => { 'type' => MESSAGES_ERROR_TYPES[status], 'message' => message } }
           end
    r.content_type = 'application/json'
    r.headers_out['retry-after'] = retry_after.to_s if retry_after
    Nginx.rputs JSON.generate(body)
    Nginx.return status
  end

  # The access handler of /v1/messages and /v1/responses: the key, the
  # method, the model of the body, a background response and the budgets of the
  # key decide whether the request goes on to the provider of its model.
  def admit(r)
    return reject(r, 400, 'the WebSocket transport is not supported') unless r.headers_in['Upgrade'].to_s.empty?

    client = client(r)
    return reject(r, 401, 'invalid API key') unless client

    store = r.store
    store[:client] = client['id']
    store[:credentials] = client['credentials']
    v = Nginx::Var.new
    v.agent_client = client['id']
    unless r.method == 'POST'
      r.headers_out['allow'] = 'POST'
      return reject(r, 405, 'the method must be POST')
    end
    model = begin
      r.body_json('model', reject_case_variants: true)
    rescue Nginx::JSONError
      return reject(r, 400, 'the request body is not valid JSON with one model')
    end
    return reject(r, 400, 'the request body has no model') unless model.is_a?(String)

    spec = MODELS[model]
    unless spec && spec['api'] == r.uri && client['models'].include?(model)
      return reject(r, 403, "this key may not use the model on #{r.uri}")
    end
    return reject(r, 400, 'background responses are not supported') if r.uri == '/v1/responses' && background?(r)

    # tables.rb stops the worker when a model lacks its prices; a tables.rb
    # copied from 3.0.0-beta.1 has no such check, so its models are refused
    # here instead of going through uncharged.
    unless spec['prices']
      Nginx.errlogger Nginx::LOG_ERR, "agent proxy: the model #{model} has no 'prices' in tables.rb"
      return reject(r, 500, "the model #{model} has no prices in tables.rb")
    end

    dict = Nginx::SharedDict['agent_usage']
    if dict.get("tokens:#{client['id']}").to_i >= client['tokens'] ||
       dict.get("micro_usd:#{client['id']}").to_i >= client['micro_usd']
      return reject(r, 429, 'the budget of this key is used up', BUDGET_PERIOD)
    end

    store[:model] = model
    store[:fallback] = spec['fallback']
    v.agent_model = model
    route(r, spec['provider'])
    Nginx.return Nginx::DECLINED
  end

  # Whether a request of the Responses API asks for a background response. The
  # provider answers it before the work is done, without the usage, and the
  # client gets the result later, by a request that this proxy does not relay:
  # the key could not be charged. A body with the name twice or in another case
  # counts as one that asks.
  def background?(r)
    r.body_json('background', reject_case_variants: true)
  rescue Nginx::JSONError
    true
  end

  # The access handler of @fallback, where error_page sends a request whose
  # provider answered 529: the provider of the fallback of the model.
  def fall_back(r)
    name = r.store[:fallback]
    return reject(r, 529, 'the provider is overloaded') unless name

    route(r, name)
    Nginx.return Nginx::DECLINED
  end

  # Assigns the variables that proxy_pass and proxy_set_header read: the
  # upstream block, the Host and TLS server name, and the credential for
  # the provider: the client's own credential for it when the key has one
  # (credentials in tables.rb), otherwise the provider's. proxy_set_header
  # sends no header whose value is empty. The provider's name goes to
  # $agent_provider of the log line.
  def route(r, name)
    provider = PROVIDERS[name]
    own = r.store[:credentials]
    credential = (own && own[name]) || provider
    v = Nginx::Var.new
    v.agent_upstream = provider['upstream']
    v.agent_upstream_host = provider['host']
    v.agent_upstream_api_key = credential['x-api-key'].to_s
    v.agent_upstream_authorization = credential['authorization'].to_s
    v.agent_provider = name
  end

  # The event filter: keeps the usage of message_start and message_delta
  # (Messages API) or of the terminal response.* event (Responses API) in
  # the store of the request: the input and output tokens, the tokens
  # written to the prompt cache (:cache_write, with the part written for
  # the longer lifetime in :cache_write_long) and those read from it
  # (:cache_read). A value of a later event replaces that of an earlier
  # one; message_delta has the output tokens so far. A field that the
  # event does not have is left as it is. :complete says that an event had the
  # output tokens. Without it, as after a response.failed whose usage is null,
  # charge estimates the usage.
  def read_usage(r)
    e = Nginx::Filter::Event.new
    case e.name
    when 'message_start'
      usage = e.json('message', 'usage')
      keep_messages(r.store, usage) if usage
    when 'message_delta'
      usage = e.json('usage')
      return unless usage

      keep_messages(r.store, usage)
      r.store[:complete] = true if usage['output_tokens']
    else
      usage = e.json('response', 'usage')
      return unless usage

      keep_responses(r.store, usage)
      r.store[:complete] = true if usage['output_tokens']
    end
  end

  # The body reader, which runs at the end of every response: keeps the usage
  # of an answer without a stream, which is one JSON object with a usage field
  # on both APIs. For a stream, read_usage has kept it. The body reader does
  # not decode a compressed answer, and keeps only max_size of a longer one:
  # the usage of these is estimated, as that of an answer without the field.
  def read_answer(r)
    store = r.store
    return if !store[:model] || store[:complete]

    b = Nginx::Filter::Body.new
    return if b.truncated? || b.content_encoding

    usage = begin
      b.json('usage')
    rescue Nginx::JSONError
      nil
    end
    return unless usage.is_a?(Hash) && usage['output_tokens']

    store[:complete] = true
    MODELS[store[:model]]['api'] == '/v1/responses' ? keep_responses(store, usage) : keep_messages(store, usage)
  end

  # The fields of a usage object of the Messages API, whose input_tokens
  # leaves out the tokens written to the cache and read from it.
  def keep_messages(store, usage)
    store[:input_tokens] = usage['input_tokens'] if usage['input_tokens']
    store[:output_tokens] = usage['output_tokens'] if usage['output_tokens']
    store[:cache_write] = usage['cache_creation_input_tokens'] if usage['cache_creation_input_tokens']
    store[:cache_read] = usage['cache_read_input_tokens'] if usage['cache_read_input_tokens']
    split = usage['cache_creation']
    store[:cache_write_long] = split['ephemeral_1h_input_tokens'] if split && split['ephemeral_1h_input_tokens']
  end

  # The fields of a usage object of the Responses API, whose input_tokens
  # includes the tokens written to the cache and read from it.
  def keep_responses(store, usage)
    store[:input_tokens] = usage['input_tokens'] if usage['input_tokens']
    store[:output_tokens] = usage['output_tokens'] if usage['output_tokens']
    details = usage['input_tokens_details']
    return unless details

    store[:cache_read] = details['cached_tokens'] if details['cached_tokens']
    store[:cache_write] = details['cache_write_tokens'] if details['cache_write_tokens']
    split = details['cache_write_tokens_details']
    store[:cache_write_long] = split['ttl_12h_tokens'] if split && split['ttl_12h_tokens']
  end

  # The usage of a response whose own usage the proxy did not read: a stream
  # that ended before the event with its output tokens, as the client closed
  # the connection or the provider failed, a stream whose last event had no
  # usage or was above the max_size of the event filter, and an answer without
  # a stream that ended early or that read_answer could not read. The provider
  # counts what it wrote until then, so the key is charged an estimate: one
  # input token for each four bytes of the request body, when no event had the
  # input tokens, and one output token for each event that passed
  # ($mruby_event_count), or, without events, for each four bytes that the
  # provider sent, or for each byte of a compressed answer or stream, whose
  # events the event filter does not read. A request that the provider got and
  # did not answer is charged its input tokens; one that the provider answered
  # with an error is not charged.
  def estimate(store)
    v = Nginx::Var.new
    answered = last_try(v.upstream_header_time)
    return unless answered ? v.status.to_s.start_with?('2') : last_try(v.upstream_connect_time)

    output = v.mruby_event_count.to_i
    if output.zero?
      output = last_try(v.upstream_response_length).to_i
      output = (output + 3) / 4 if ['', 'identity'].include?(v.upstream_http_content_encoding.to_s)
    end
    store[:input_tokens] ||= (v.content_length.to_i + 3) / 4
    store[:output_tokens] = output if store[:output_tokens].to_i < output
  end

  # An $upstream_* variable has a value for each provider that the request went
  # to, such as "0.012 : 0.008" after a fallback, and "-" where there is none:
  # the value of the last provider, or nil.
  def last_try(value)
    last = value.to_s.split(' ')[-1]
    last unless last == '-'
  end

  # The log handler, which runs before access_log: charges the usage that
  # read_usage or read_answer kept to the counters of the key, and assigns the
  # tokens and the price to the variables of the log line. admit and route
  # assigned the client, the model and the provider before the request went on.
  #
  # The price is in picodollars (prices per million tokens in millionths of
  # a dollar, times tokens), rounded up to a whole millionth of a dollar, so
  # that the rounding never lets a budget be exceeded. The Responses API
  # counts the tokens written to the cache and read from it inside
  # input_tokens, the Messages API beside it. Tokens written to the cache
  # beyond the split of message_start (a message_delta may report more) are
  # priced as written for the shorter lifetime. The input tokens of the log
  # line and of the token budget are all input tokens, cache reads included.
  def charge(r)
    store = r.store
    return unless store[:model]

    estimate(store) unless store[:complete]
    return unless store[:input_tokens] || store[:output_tokens]

    spec = MODELS[store[:model]]
    price = spec['prices']
    input = store[:input_tokens].to_i
    output = store[:output_tokens].to_i
    write = store[:cache_write].to_i
    long = store[:cache_write_long].to_i
    read = store[:cache_read].to_i
    long = write if long > write
    uncached = spec['api'] == '/v1/responses' ? input - read - write : input
    uncached = 0 if uncached < 0
    total_input = uncached + write + read
    pico = uncached * price['input'] + (write - long) * price['cache_write'] + long * price['cache_write_long'] +
           read * price['cache_read'] + output * price['output']
    micro_usd = (pico + 999_999) / 1_000_000
    v = Nginx::Var.new
    v.agent_input_tokens = total_input.to_s
    v.agent_output_tokens = output.to_s
    v.agent_micro_usd = micro_usd.to_s
    dict = Nginx::SharedDict['agent_usage']
    dict.incr("tokens:#{store[:client]}", total_input + output, BUDGET_PERIOD)
    dict.incr("micro_usd:#{store[:client]}", micro_usd, BUDGET_PERIOD)
  end

  # The content handler of GET /v1/models: the models of the key, in the
  # format of the Models API, which Claude Code reads for model discovery.
  def models(r)
    client = client(r)
    return reject(r, 401, 'invalid API key') unless client

    Nginx::Var.new.agent_client = client['id']
    data = client['models'].map do |id|
      spec = MODELS[id]
      { 'type' => 'model', 'id' => id, 'display_name' => spec['display_name'], 'created_at' => spec['created_at'] }
    end
    r.content_type = 'application/json'
    Nginx.rputs JSON.generate({ 'data' => data, 'has_more' => false,
                                'first_id' => data.empty? ? nil : data[0]['id'],
                                'last_id' => data.empty? ? nil : data[-1]['id'] })
    Nginx.return Nginx::HTTP_OK
  end
end
```

`tables.rb` holds the keys, the models and the providers. Each worker
runs it when it starts (`mruby_init_worker`), as the user that
`nginx.conf` names.

```ruby title="tables.rb"
# The tables of the reference agent proxy (README.md in this folder): the
# client keys, the models and the providers that proxy.rb looks up. nginx
# runs this file in each worker when the worker starts (mruby_init_worker in
# nginx.conf). The keys and credentials are public demonstration values: do
# not use them for a service that others can reach.
module AgentProxy
  # The counters of a key start again this many seconds after its first
  # charge. A key whose budget is used up gets 429 with this retry-after.
  BUDGET_PERIOD = 3600

  # Client key => the id of the client in the counters and the log, the
  # models it may use, and its budgets for BUDGET_PERIOD: tokens (every
  # input token counts, cache reads included, and every output token), and
  # money in millionths of a US dollar. Both budgets count the requests of
  # both APIs. The budgets of team are above what the README and the load
  # tests of the repository use. A key may also have credentials: provider
  # => the credential that the proxy sends to that provider for this key in
  # place of the provider's own, as a project key for each member of the
  # organization (OpenAI asks for one); trial has its own for provider b.
  KEYS = {
    'local-key-team' => { 'id' => 'team', 'models' => %w[mock-claude-large mock-claude-small mock-gpt],
                          'tokens' => 1_000_000_000, 'micro_usd' => 10_000_000_000 },
    'local-key-trial' => { 'id' => 'trial', 'models' => %w[mock-claude-small mock-gpt],
                           'tokens' => 200, 'micro_usd' => 1_000_000,
                           'credentials' => { 'b' => { 'authorization' => 'Bearer local-upstream-b-trial' } } }
  }

  # Model => the path of its API, its provider, and the provider that gets
  # the request when the first answers 529 (c, which takes the Messages
  # API only, for every model of /v1/messages); its prices; and the fields
  # of GET /v1/models. Claude Code lists a model from the gateway only when
  # its id contains "claude".
  #
  # The prices are in millionths of a dollar per million tokens: $0.30 per
  # million tokens is 300_000, the cache-read price of mock-claude-large.
  # input is the price of the input tokens that the cache does not hold;
  # cache_write that of the tokens written to the cache for the shorter
  # lifetime (5 minutes in the Messages API, 30 minutes in the Responses
  # API), cache_write_long for the longer one (1 hour, 12 hours);
  # cache_read that of the tokens read from it; output that of the output
  # tokens. One price for each kind: a price that depends on the length of
  # the prompt or on the processing tier is not expressed.
  MODELS = {
    'mock-claude-large' => { 'api' => '/v1/messages', 'provider' => 'a', 'fallback' => 'c',
                             'prices' => { 'input' => 3_000_000, 'output' => 15_000_000, 'cache_write' => 3_750_000,
                                           'cache_write_long' => 6_000_000, 'cache_read' => 300_000 },
                             'display_name' => 'Mock Claude Large', 'created_at' => '2026-12-01T00:00:00Z' },
    'mock-claude-small' => { 'api' => '/v1/messages', 'provider' => 'a', 'fallback' => 'c',
                             'prices' => { 'input' => 1_000_000, 'output' => 5_000_000, 'cache_write' => 1_250_000,
                                           'cache_write_long' => 2_000_000, 'cache_read' => 100_000 },
                             'display_name' => 'Mock Claude Small', 'created_at' => '2026-12-01T00:00:00Z' },
    'mock-gpt' => { 'api' => '/v1/responses', 'provider' => 'b',
                    'prices' => { 'input' => 2_000_000, 'output' => 8_000_000, 'cache_write' => 2_500_000,
                                  'cache_write_long' => 5_000_000, 'cache_read' => 200_000 },
                    'display_name' => 'Mock GPT', 'created_at' => '2026-12-01T00:00:00Z' }
  }

  # Provider => the upstream block of nginx.conf (with the scheme), the
  # Host and TLS server name that it gets, and the credential that the
  # proxy sends in place of the client's: in x-api-key, as the Anthropic
  # API reads it, or in Authorization, as the OpenAI API reads it. a and c
  # take the Messages API, b the Responses API.
  PROVIDERS = {
    'a' => { 'upstream' => 'http://provider_a', 'host' => 'provider-a.test', 'x-api-key' => 'local-upstream-a' },
    'b' => { 'upstream' => 'http://provider_b', 'host' => 'provider-b.test',
             'authorization' => 'Bearer local-upstream-b' },
    'c' => { 'upstream' => 'http://provider_c', 'host' => 'provider-c.test', 'x-api-key' => 'local-upstream-c' }
  }

  # A model without all five prices stops the worker when it starts, with
  # this message in the error log, instead of letting its requests through
  # uncharged. A tables.rb of 3.0.0-beta.1 (input_price and output_price)
  # has no such check: AgentProxy.admit then answers its models with 500.
  PRICE_KEYS = %w[input output cache_write cache_write_long cache_read]
  MODELS.each do |id, model|
    raise "#{id}: 'prices' needs #{PRICE_KEYS.join(', ')}" unless PRICE_KEYS.all? { |k| (model['prices'] || {})[k] }
  end
end
```

`compose.yaml` runs nginx and the three mocks from the same image.

```yaml title="compose.yaml"
# The reference agent proxy (README.md in this folder): nginx with
# ngx_mruby, and three mock providers (test/soak/mock_llm.rb): A and C, to
# which the proxy sends the Messages API, and B, to which it sends the
# Responses API. The providers run in the network of the nginx container,
# on 127.0.0.1:9001, 127.0.0.1:9002 and 127.0.0.1:9003, and are not
# published. All four use the image of examples/start/Dockerfile, which
# has Ruby for the build.
name: ngx-mruby-agent-proxy
services:
  nginx:
    build:
      context: ../..
      dockerfile: examples/start/Dockerfile
    ports:
      - "127.0.0.1:8080:8080"
    # Read nginx.conf and the Ruby files from disk.
    volumes:
      - .:/example:ro
    healthcheck:
      test: ["CMD", "curl", "-fsS", "-o", "/dev/null", "-H", "x-api-key: local-key-team", "http://127.0.0.1:8080/v1/models"]
      # Every second while nginx starts, then every 30 seconds.
      start_period: 120s
      start_interval: 1s
      interval: 30s
      timeout: 2s
      retries: 3

  # PROVIDER_A_OPTIONS adds options of the mock, such as "--status 529".
  provider-a:
    build:
      context: ../..
      dockerfile: examples/start/Dockerfile
    network_mode: "service:nginx"
    init: true
    volumes:
      - ../../test/soak/mock_llm.rb:/mock/mock_llm.rb:ro
    command: ruby /mock/mock_llm.rb --port 9001 ${PROVIDER_A_OPTIONS:-}
    healthcheck:
      test: ["CMD", "ruby", "-rsocket", "-e", "Socket.tcp('127.0.0.1', 9001, connect_timeout: 1).close"]
      start_period: 120s
      start_interval: 1s
      interval: 30s
      timeout: 2s
      retries: 3

  provider-b:
    build:
      context: ../..
      dockerfile: examples/start/Dockerfile
    network_mode: "service:nginx"
    init: true
    volumes:
      - ../../test/soak/mock_llm.rb:/mock/mock_llm.rb:ro
    command: ruby /mock/mock_llm.rb --port 9002
    healthcheck:
      test: ["CMD", "ruby", "-rsocket", "-e", "Socket.tcp('127.0.0.1', 9002, connect_timeout: 1).close"]
      start_period: 120s
      start_interval: 1s
      interval: 30s
      timeout: 2s
      retries: 3

  provider-c:
    build:
      context: ../..
      dockerfile: examples/start/Dockerfile
    network_mode: "service:nginx"
    init: true
    volumes:
      - ../../test/soak/mock_llm.rb:/mock/mock_llm.rb:ro
    command: ruby /mock/mock_llm.rb --port 9003
    healthcheck:
      test: ["CMD", "ruby", "-rsocket", "-e", "Socket.tcp('127.0.0.1', 9003, connect_timeout: 1).close"]
      start_period: 120s
      start_interval: 1s
      interval: 30s
      timeout: 2s
      retries: 3
```

`team.conf` and `trial.conf` give curl the content type and a client key.

```text title="team.conf"
# The local key of the client team. All keys of this example are public
# demonstration values, not for a service that others can reach.
header = "content-type: application/json"
header = "x-api-key: local-key-team"
silent
show-error
```

```text title="trial.conf"
# The local key of the client trial, which may use mock-claude-small and
# mock-gpt, and 200 tokens an hour of both together. All keys of this
# example are public demonstration values, not for a service that others
# can reach.
header = "content-type: application/json"
header = "x-api-key: local-key-trial"
silent
show-error
```

`message.json` is the request of the Messages API that the steps send.

```json title="message.json"
{"model": "mock-claude-large", "max_tokens": 1024, "stream": true, "messages": [{"role": "user", "content": "Say hello."}]}
```

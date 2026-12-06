# Reference agent proxy

One local endpoint for agent clients, in front of two providers:
nginx with ngx_mruby checks the client's key, the model and the key's budget,
sends the request to the provider of the model with the provider's own
credential, relays the stream as it arrives, reads the token usage from the
stream, and charges it to the key. When the provider of a Claude model
answers 529 (overloaded), the request goes to a second provider. Each
request leaves one JSON line in the access log.

The two providers are mocks (`test/soak/mock_llm.rb` of this repository):
provider A answers like the Anthropic Messages API, provider B like the
Messages API and the OpenAI Responses API. They count tokens from the size of
the request and send fixed text. No provider account, API key or network
access to a provider is needed, and nothing here calls a model.

This is an example of the **v3 development branch `next`**. The keys, the
budgets and the prices in `tables.rb` are public demonstration values. Do
not expose this configuration as a service that others can reach. The
[agent proxy guide](../../docs/guides/agent-proxy.md) describes how to point
Claude Code and Codex at a proxy like this one, and how to trace requests
with OpenTelemetry. Its settings for the two clients follow the
documentation of each client; neither client has been run against this
proxy yet.

## Before you start

You need Docker with the Compose plugin (`docker compose`), git, curl and a
network connection. The first run builds nginx and mruby from this checkout
with `examples/start/Dockerfile`; it downloads nginx from nginx.org and the
gems pinned by `build_config.rb.lock` from GitHub. The two mocks run with the
Ruby of the same image.

[`compose.yaml`](compose.yaml) publishes port 8080 only on `127.0.0.1`. The
mocks listen on `127.0.0.1:9001` (A) and `127.0.0.1:9002` (B) in the network
of the nginx container and are not published to the host.

## Start the proxy

```console
$ git clone --branch next https://github.com/matsumotory/ngx_mruby.git
$ cd ngx_mruby/examples/agent-proxy
$ docker compose up --build --wait
```

`--wait` returns when nginx answers `GET /v1/models` and both mocks accept
connections. Keep `examples/agent-proxy` as the working directory for every
command on this page. `team.conf` gives curl the JSON content type and the
key of the client `team`; `trial.conf` that of the client `trial`.

## List the models of a key

Claude Code asks a gateway for `GET /v1/models` to find the models it may
offer. The proxy answers with the models that `tables.rb` allows for the
key, in the format of the Anthropic Models API:

```console
$ curl -K team.conf localhost:8080/v1/models
{"data":[{"type":"model","id":"mock-claude-large","display_name":"Mock Claude Large","created_at":"2026-12-01T00:00:00Z"},{"type":"model","id":"mock-claude-small","display_name":"Mock Claude Small","created_at":"2026-12-01T00:00:00Z"},{"type":"model","id":"mock-gpt","display_name":"Mock GPT","created_at":"2026-12-01T00:00:00Z"}],"has_more":false,"first_id":"mock-claude-large","last_id":"mock-gpt"}
```

## Stream a message

`message.json` asks `mock-claude-large` for a stream. The header
`x-mock-events: 2` tells the mock to send two text events; the proxy sends
every request header on to the provider except the client's key. The
stream reaches the client as the provider sent it:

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
`AgentProxy.charge` adds the tokens and their price (31 × 3 + 2 × 15
millionths of a dollar for this model) to the counters of the key, and the
access log writes the line of the request:

```console
$ docker compose logs --no-log-prefix nginx | grep '"req-1"'
{"id":"req-1","client":"team","model":"mock-claude-large","provider":"a","status":200,"upstream_status":"200","input_tokens":"31","output_tokens":"2","micro_usd":"123"}
```

The provider got its own key, not the client's. The mock answers with the
port it listens on and the credential it received:

```console
$ curl -K team.conf localhost:8080/v1/messages -H 'x-mock-events: 2' --data-binary @message.json -o /dev/null -D - | grep -i '^x-mock-' | tr -d '\r'
x-mock-port: 9001
x-mock-x-api-key: local-upstream-a
```

## Stream a response for Codex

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

## Requests that the proxy answers itself

A request without a known key gets 401, a model that the key may not use,
or that is not on the path of its API, gets 403, and a body that is not JSON
with one `model` gets 400. The proxy writes these errors in the format of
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
```

## A key over its budget

The key of `trial` may use 200 tokens an hour. The proxy checks the
counters of the key before it sends a request on, and charges the usage
after the stream, so one request may go above the budget: this one uses
12 input and 200 output tokens. The counters are in the shared dictionary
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

## Fall back when a provider is overloaded

Start provider A again with `--status 529`, so that it answers every request
with 529 (overloaded). `--no-deps` keeps nginx and provider B running:
provider A shares the network of the nginx container, and without the
option some versions of Compose create the nginx container again, which
leaves provider B in the network of the old one.

```console
$ PROVIDER_A_OPTIONS='--status 529' docker compose up -d --wait --no-deps provider-a
```

`proxy_intercept_errors on` and `error_page 529 = @fallback` send the request
to the named location `@fallback`, where `AgentProxy.fall_back` routes it to
the fallback provider of the model in `tables.rb`, B, with B's credential.
nginx sends the same request body again. The client gets B's stream, and
`$upstream_status` shows both answers:

```console
$ curl -K team.conf localhost:8080/v1/messages -H 'x-request-id: req-4' -H 'x-mock-events: 2' --data-binary @message.json -o /dev/null -D - | grep -i '^x-mock-' | tr -d '\r'
x-mock-port: 9002
x-mock-authorization: Bearer local-upstream-b
$ docker compose logs --no-log-prefix nginx | grep '"req-4"'
{"id":"req-4","client":"team","model":"mock-claude-large","provider":"b","status":200,"upstream_status":"529 : 200","input_tokens":"31","output_tokens":"2","micro_usd":"123"}
```

Start provider A again without the option:

```console
$ docker compose up -d --wait --no-deps provider-a
```

## What the example leaves out

- A response without a stream (`"stream": false`) goes through, but its
  usage is not charged: the event filter reads only server-sent events.
- The budget is checked before a request and charged after it, so the
  requests that are in flight when a key reaches its budget all finish.
- Only `/v1/messages`, `/v1/responses` and `GET /v1/models` are proxied;
  every other path gets 404, `/v1/messages/count_tokens` included.
- A request to upgrade to WebSocket gets 400: the proxy relays the
  Responses API over HTTP only.
- The keys and prices are in `tables.rb`, which nginx reads when it starts.

## Real providers

To send the requests to real providers, change these, and keep the
provider keys out of the files of the repository:

1. Build nginx with `--with-http_ssl_module`, which `examples/start/Dockerfile`
   leaves out.
2. In `nginx.conf`, point the upstream blocks at the providers
   (`server api.anthropic.com:443;`, `server api.openai.com:443;`), and add,
   in the `server` block, the server name and the check of the certificate:

   ```nginx
   proxy_ssl_server_name on;
   proxy_ssl_name $agent_upstream_host;
   proxy_ssl_verify on;
   proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
   ```

3. In `tables.rb`, give each provider `https://` in `upstream`, its host
   name in `host`, and its credential, read for example from a file that
   only nginx may read.
4. In `tables.rb`, name as the `fallback` of a model only a provider that
   takes the same API and the same model. Mock B answers both APIs, so the
   example sends the Claude models to it; with provider A at
   `api.anthropic.com` and provider B at `api.openai.com`, a 529 of A would
   send the Messages API request, prompt included, to the OpenAI API. Add a
   second endpoint of the Messages API as a provider of its own, with the
   credential header that it reads, and name it as the fallback of the
   Claude models, or remove their `fallback`, so that the client gets the
   529.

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
# in front of two mock providers, which compose.yaml runs on 127.0.0.1:9001
# and 127.0.0.1:9002 in the network of this container.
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

    log_format agent escape=json
        '{"id":"$http_x_request_id","client":"$agent_client","model":"$agent_model",'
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

    server {
        listen 8080;

        # Request bodies up to the 32 MB of the Messages API. A body above
        # 1m goes to a temporary file, where body_json reads it and from
        # where proxy_pass sends it.
        client_max_body_size 32m;
        client_body_buffer_size 1m;

        # Read the usage of a stream, then charge it and write the log line
        # at the end of the request. They are given here so that they run in
        # @fallback as well.
        mruby_output_event_filter_code 'AgentProxy.read_usage(Nginx::Request.new)'
            events=message_start,message_delta,response.completed,response.incomplete,response.failed
            max_size=4m;
        mruby_log_handler_code 'AgentProxy.charge(Nginx::Request.new)';

        # The provider gets its own credential in place of the client's, and
        # its own Host. Every other request header goes on unchanged. A
        # provider on https also needs its TLS server name and the check of
        # its certificate ("Real providers" in README.md).
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $agent_upstream_host;
        proxy_set_header x-api-key $agent_upstream_api_key;
        proxy_set_header Authorization $agent_upstream_authorization;

        # Relay a stream as it arrives. A provider that sends no response
        # header within 60 s is given up (504); a stream may pause for up to
        # 600 s, above the 300 s that Claude Code waits for a byte.
        proxy_buffering off;
        mruby_upstream_first_byte_timeout 60s;
        proxy_read_timeout 600s;

        location = /v1/messages {
            mruby_enable_read_request_body on;
            mruby_access_handler_code 'AgentProxy.admit(Nginx::Request.new)';
            # A 529 (overloaded) of the provider sends the request to the
            # fallback provider of its model. Every other status of the
            # provider reaches the client with its body.
            proxy_intercept_errors on;
            error_page 529 = @fallback;
            proxy_pass $agent_upstream;
        }

        location = /v1/responses {
            mruby_enable_read_request_body on;
            mruby_access_handler_code 'AgentProxy.admit(Nginx::Request.new)';
            proxy_pass $agent_upstream;
        }

        location @fallback {
            mruby_access_handler_code 'AgentProxy.fall_back(Nginx::Request.new)';
            proxy_pass $agent_upstream;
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
                           404 => 'not_found_error', 429 => 'rate_limit_error', 529 => 'overloaded_error' }
  RESPONSES_ERROR_TYPES = { 429 => 'rate_limit_error', 529 => 'server_error' }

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
  # model of the body and the budgets of the key decide whether the request
  # goes on to the provider of its model.
  def admit(r)
    return reject(r, 400, 'the WebSocket transport is not supported') unless r.headers_in['Upgrade'].to_s.empty?

    client = client(r)
    return reject(r, 401, 'invalid API key') unless client

    store = r.store
    store[:client] = client['id']
    v = Nginx::Var.new
    v.agent_client = client['id']
    model = begin
      r.body_json('model')
    rescue Nginx::JSONError
      return reject(r, 400, 'the request body is not valid JSON with one model')
    end
    return reject(r, 400, 'the request body has no model') unless model.is_a?(String)

    spec = MODELS[model]
    unless spec && spec['api'] == r.uri && client['models'].include?(model)
      return reject(r, 403, "this key may not use the model on #{r.uri}")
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

  # The access handler of @fallback, where error_page sends a request whose
  # provider answered 529: the provider of the fallback of the model.
  def fall_back(r)
    name = r.store[:fallback]
    return reject(r, 529, 'the provider is overloaded') unless name

    route(r, name)
    Nginx.return Nginx::DECLINED
  end

  # Assigns the variables that proxy_pass and proxy_set_header read: the
  # upstream block, the Host and TLS server name, and the credential of the
  # provider. proxy_set_header sends no header whose value is empty. The
  # provider's name goes to $agent_provider of the log line.
  def route(r, name)
    provider = PROVIDERS[name]
    v = Nginx::Var.new
    v.agent_upstream = provider['upstream']
    v.agent_upstream_host = provider['host']
    v.agent_upstream_api_key = provider['x-api-key'].to_s
    v.agent_upstream_authorization = provider['authorization'].to_s
    v.agent_provider = name
  end

  # The event filter: keeps the usage of message_start and message_delta
  # (Messages API) or of the terminal response.* event (Responses API) in
  # the store of the request. message_delta has the output tokens so far.
  def read_usage(r)
    e = Nginx::Filter::Event.new
    usage = case e.name
            when 'message_start' then e.json('message', 'usage')
            when 'message_delta' then e.json('usage')
            else e.json('response', 'usage')
            end
    return unless usage

    store = r.store
    store[:input_tokens] = usage['input_tokens'] if usage['input_tokens']
    store[:output_tokens] = usage['output_tokens'] if usage['output_tokens']
  end

  # The log handler, which runs before access_log: charges the usage that
  # read_usage kept to the counters of the key, and assigns the tokens and
  # the price to the variables of the log line. admit and route assigned the
  # client, the model and the provider before the request went on.
  def charge(r)
    store = r.store
    return unless store[:model] && (store[:input_tokens] || store[:output_tokens])

    spec = MODELS[store[:model]]
    input = store[:input_tokens].to_i
    output = store[:output_tokens].to_i
    micro_usd = input * spec['input_price'] + output * spec['output_price']
    v = Nginx::Var.new
    v.agent_input_tokens = input.to_s
    v.agent_output_tokens = output.to_s
    v.agent_micro_usd = micro_usd.to_s
    dict = Nginx::SharedDict['agent_usage']
    dict.incr("tokens:#{store[:client]}", input + output, BUDGET_PERIOD)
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
runs it when it starts (`mruby_init_worker`).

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
  # models it may use, and its budgets for BUDGET_PERIOD: tokens, and money
  # in millionths of a US dollar. The budgets of team are above what the
  # README and the load tests of the repository use.
  KEYS = {
    'local-key-team' => { 'id' => 'team', 'models' => %w[mock-claude-large mock-claude-small mock-gpt],
                          'tokens' => 1_000_000_000, 'micro_usd' => 10_000_000_000 },
    'local-key-trial' => { 'id' => 'trial', 'models' => %w[mock-claude-small],
                           'tokens' => 200, 'micro_usd' => 1_000_000 }
  }

  # Model => the path of its API, its provider, and the provider that gets
  # the request when the first answers 529 (every model of /v1/messages
  # names one); the price of a token in millionths of a dollar; and the
  # fields of GET /v1/models. Claude Code lists a model from the gateway
  # only when its id contains "claude".
  MODELS = {
    'mock-claude-large' => { 'api' => '/v1/messages', 'provider' => 'a', 'fallback' => 'b',
                             'input_price' => 3, 'output_price' => 15,
                             'display_name' => 'Mock Claude Large', 'created_at' => '2026-12-01T00:00:00Z' },
    'mock-claude-small' => { 'api' => '/v1/messages', 'provider' => 'a', 'fallback' => 'b',
                             'input_price' => 1, 'output_price' => 5,
                             'display_name' => 'Mock Claude Small', 'created_at' => '2026-12-01T00:00:00Z' },
    'mock-gpt' => { 'api' => '/v1/responses', 'provider' => 'b',
                    'input_price' => 2, 'output_price' => 8,
                    'display_name' => 'Mock GPT', 'created_at' => '2026-12-01T00:00:00Z' }
  }

  # Provider => the upstream block of nginx.conf (with the scheme), the
  # Host and TLS server name that it gets, and the credential that the
  # proxy sends in place of the client's: in x-api-key, as the Anthropic
  # API reads it, or in Authorization, as the OpenAI API reads it.
  PROVIDERS = {
    'a' => { 'upstream' => 'http://provider_a', 'host' => 'provider-a.test', 'x-api-key' => 'local-upstream-a' },
    'b' => { 'upstream' => 'http://provider_b', 'host' => 'provider-b.test',
             'authorization' => 'Bearer local-upstream-b' }
  }
end
```

`compose.yaml` runs nginx and the two mocks from the same image.

```yaml title="compose.yaml"
# The reference agent proxy (README.md in this folder): nginx with
# ngx_mruby, and two mock providers that answer like the Messages API and the
# Responses API (test/soak/mock_llm.rb). The providers run in the network of
# the nginx container, on 127.0.0.1:9001 and 127.0.0.1:9002, and are not
# published. All three use the image of examples/start/Dockerfile, which
# has Ruby for the build.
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
# The local key of the client trial, which may use mock-claude-small only,
# and 200 tokens an hour. All keys of this example are public demonstration
# values, not for a service that others can reach.
header = "content-type: application/json"
header = "x-api-key: local-key-trial"
silent
show-error
```

`message.json` is the request of the Messages API that the steps send.

```json title="message.json"
{"model": "mock-claude-large", "max_tokens": 1024, "stream": true, "messages": [{"role": "user", "content": "Say hello."}]}
```

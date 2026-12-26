# Model API configuration examples

See how nginx and Ruby route a model API request and record its usage in three steps.

1. [Route by model name](#1-route-by-model-name): check the requested model and select its upstream.
2. [Read streamed usage](#2-read-streamed-usage): read token counts while nginx relays the response.
3. [Charge usage to the key](#3-charge-usage-to-the-key): add the reported usage and check the budget on later requests.

Model API relay has been available since v3.0.0-beta.1. The excerpts use the development branch `next`, where the proxy requests uncompressed responses to read usage and accounts for prompt caching.

The first and third examples use the reference proxy. The second uses a separate Messages API integration test. Each section links to the full configuration and test, including declarations and setup omitted here.

## 1. Route by model name

The client key identifies the models the request may use. The access handler reads `model` from the JSON body, checks the model table and the key's permissions, then sets the upstream variable used by `proxy_pass`.

In the reference proxy's `nginx.conf`, this location reads the body before calling `AgentProxy.admit`:

```nginx title="nginx.conf"
location = /v1/responses {
    mruby_enable_read_request_body on;
    mruby_access_handler_code 'AgentProxy.admit(Nginx::Request.new)';
    proxy_pass $agent_upstream$uri$is_args$args;
}
```

Inside `AgentProxy.admit`, the following excerpt reads and checks the model. The full handler also authenticates the key and checks its budget before `route` sets the upstream and provider credentials.

```ruby title="proxy.rb"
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
# …
route(r, spec['provider'])
```

An invalid JSON body or missing string-valued model gets 400. A model that is unknown, belongs to another API path or is not allowed for the key gets 403. nginx forwards an accepted request using the credentials configured for the upstream instead of the incoming client key.

<nav class="example-sources" aria-label="Routing sources">
<a href="https://github.com/matsumotory/ngx_mruby/blob/next/examples/agent-proxy/nginx.conf#L121-L125">nginx configuration</a>
<a href="https://github.com/matsumotory/ngx_mruby/blob/next/examples/agent-proxy/proxy.rb#L55-L85">Ruby source</a>
<a href="https://github.com/matsumotory/ngx_mruby/blob/next/test/t/cases/agent_reference.rb">Integration test</a>
</nav>

## 2. Read streamed usage

This separate integration test relays the Messages API. nginx forwards each event unchanged, while the Ruby event filter reads input tokens from `message_start` and cumulative output tokens from `message_delta`.

The location selects the two event names. Its upstream is a local mock; the complete test configuration also declares the variables used by the filter and the access log.

```nginx title="nginx.conf"
location /v1/messages {
    proxy_buffering off;
    proxy_pass http://127.0.0.1:18226;
    mruby_output_event_filter build/nginx/html/guide_event_filter.rb cache
        events=message_start,message_delta;
}
```

The filter stores the latest output count rather than adding each `message_delta` value, because that value counts the whole message so far:

```ruby title="guide_event_filter.rb"
e = Nginx::Filter::Event.new
v = Nginx::Var.new
case e.name
when "message_start"
  v.input_tokens = e.json("message", "usage", "input_tokens").to_s
when "message_delta"
  # The usage of message_delta counts the output of the whole message.
  v.output_tokens = e.json("usage", "output_tokens").to_s
end
```

The test checks that all four events reach the client in order and that the access log contains the expected token counts. This filter observes the stream; a filter that changes or stops events has the parameter `change` ([Apply a guardrail to a streamed response](event-guardrail.md)). The event filter does not decode compressed responses. See [reading usage from SSE](event-filter.md) for the complete sample, event-size limits and the configuration for uncompressed responses.

<nav class="example-sources" aria-label="Stream usage sources">
<a href="https://github.com/matsumotory/ngx_mruby/blob/next/test/conf/conf.d/85-guide-event-filter.conf#L14-L19">nginx configuration</a>
<a href="https://github.com/matsumotory/ngx_mruby/blob/next/test/html/guide_event_filter.rb#L5-L13">Ruby source</a>
<a href="https://github.com/matsumotory/ngx_mruby/blob/next/test/t/cases/guides.rb">Integration test</a>
</nav>

## 3. Charge usage to the key

In the reference proxy, a shared dictionary stores counters in nginx shared memory so every worker can read and update them. Declare `agent_usage` in the `http` block, and call `AgentProxy.charge` from the server's log handler:

```nginx title="nginx.conf"
mruby_shared_dict agent_usage 1m;
# …
mruby_log_handler_code 'AgentProxy.charge(Nginx::Request.new)';
```

The full handler calculates total input tokens, output tokens and estimated cost from reported usage and the prices in `tables.rb`. This excerpt then adds the amounts to the client key's counters. The log handler runs before nginx writes the access log.

```ruby title="proxy.rb"
v.agent_micro_usd = micro_usd.to_s
dict = Nginx::SharedDict['agent_usage']
dict.incr("tokens:#{store[:client]}", total_input + output, BUDGET_PERIOD)
dict.incr("micro_usd:#{store[:client]}", micro_usd, BUDGET_PERIOD)
```

Later requests check these counters in the access handler. Once either the token or monetary budget is used up, the handler returns 429. Accounting is per host and depends on the usage that the provider reports, in the events of a stream or in an answer without one: a response whose usage the proxy cannot read, such as a stream that ends before the event with it, is charged by an estimate. Requests already in flight can overshoot the budget. The amount is an estimate based on configured prices, not a provider invoice.

<nav class="example-sources" aria-label="Accounting sources">
<a href="https://github.com/matsumotory/ngx_mruby/blob/next/examples/agent-proxy/nginx.conf">nginx configuration</a>
<a href="https://github.com/matsumotory/ngx_mruby/blob/next/examples/agent-proxy/proxy.rb#L276-L279">Ruby source</a>
<a href="https://github.com/matsumotory/ngx_mruby/blob/next/test/t/cases/agent_reference.rb">Integration test</a>
</nav>

## Run the complete proxy

Use [the reference proxy's Docker instructions](../../examples/agent-proxy/README.md) to start the complete configuration and send requests to its mock providers. The steps include checking the access log, exhausting a key's budget and trying the fallback upstream.

For the surrounding configuration and current limits, continue with [relaying model API requests](agent-proxy.md). For the APIs used by these excerpts, see [reading a JSON body value](body-json.md) and [reading usage from SSE](event-filter.md).

# Set the rules of an AI gateway in one Ruby file

Run the gateway of the [home page](https://ngx.mruby.org/) on your machine: nginx
in front of two model APIs and an MCP server. One Ruby file, `gateway.rb`, says
which model API gets a request, how many tokens a key may use, and which MCP
tools a client may call. You change a line, and the next request follows it.

The model APIs and the MCP server are stand-ins in the same container, so you need
no API key, and nothing goes to a provider. The example is for a trial, not for a
public service.

## Before you start

You need Docker with the Compose plugin (`docker compose`), git and curl. The
image is that of the newest pre-release of v3, so nothing is built. The example
needs v3, which is in development: v2 has neither the
[shared dictionary](../../docs/directives/README.md#mruby_shared_dict) that counts
the tokens nor the filters that read them from the answers. The gateway
listens on port 8080 of `127.0.0.1` only; with `PORT=18080` in front of each
command, it takes that port instead.

## Start the gateway

```console
$ git clone --depth 1 --branch next --filter=blob:none --sparse https://github.com/matsumotory/ngx_mruby.git
$ cd ngx_mruby && git sparse-checkout set examples/gateway && cd examples/gateway
$ docker compose up --wait
```

Two scripts send the requests: `ask.sh` to the model APIs, and `mcp.sh` to the MCP
server. The first word after the script is the key of the client: `local-reader`
or `local-writer`. Each script prints the answer and its status.

## Send a model to another API

`gateway.rb` has a table of the models:

```ruby
models = {
  "model-a" => "api_a",
  "model-b" => "api_b",
}
```

Ask `model-a`, and `api_a` answers. Change the line, and the next request, which
is the same, goes to `api_b`. nginx does not reload its configuration.

```console
$ sh ask.sh local-reader model-a
{"answered_by":"api_a","usage":{"input_tokens":30,"output_tokens":20}}
200
$ sed -i.orig 's/"model-a" => "api_a"/"model-a" => "api_b"/' gateway.rb
$ sleep 1
$ sh ask.sh local-reader model-a
{"answered_by":"api_b","usage":{"input_tokens":30,"output_tokens":20}}
200
```

With Docker Desktop, the container can read the previous version of a file for a
moment, so a `sleep 1` follows each change here. `sed -i` writes a new file and
renames it, so that no request reads a file that is written in half. An editor
that writes in place can make requests fail while it saves.

## Refuse the next request over the token limit

A key may use 200 tokens a day here (`limits` in `gateway.rb`), and each answer
above has used 50. nginx counts the tokens that the answer names. Two more answers use up the limit, and the next
request gets 429. It does not reach a model API.

```console
$ sh ask.sh local-reader model-a
{"answered_by":"api_b","usage":{"input_tokens":30,"output_tokens":20}}
200
$ sh ask.sh local-reader model-a
{"answered_by":"api_b","usage":{"input_tokens":30,"output_tokens":20}}
200
$ sh ask.sh local-reader model-a
429
```

Raise the limit, and the key goes on:

```console
$ sed -i.limit 's/"tokens" => 200/"tokens" => 300/' gateway.rb
$ sleep 1
$ sh ask.sh local-reader model-a
{"answered_by":"api_b","usage":{"input_tokens":30,"output_tokens":20}}
200
```

## Choose the MCP tools of a client

The MCP server has three tools. The client `reader` may use two of them, and
`writer` all three:

```ruby
tools = {
  "reader" => %w[search fetch],
  "writer" => %w[search fetch write],
}
```

`reader` sees two tools, and a call of `write` is refused before it reaches the
server. The same call with the key of `writer` passes.

```console
$ sh mcp.sh local-reader list
{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","ttlMs":60000,"cacheScope":"private","tools":[{"name":"search","inputSchema":{"type":"object"}},{"name":"fetch","inputSchema":{"type":"object"}}]}}
200
$ sh mcp.sh local-reader call write
{"jsonrpc":"2.0","id":1,"error":{"code":-31006,"message":"The tool is not allowed"}}
403
$ sh mcp.sh local-writer call write
{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","content":[{"type":"text","text":"write done"}]}}
200
```

A key that `gateway.rb` does not know gets 401, and a model that is not in the
table gets 403:

```console
$ sh ask.sh nobody model-a
401
$ sh ask.sh local-reader model-c
403
```

## Remove it

```console
$ docker compose down
$ mv gateway.rb.orig gateway.rb && rm gateway.rb.limit
```

`docker rmi ghcr.io/matsumotory/ngx_mruby:3.0.0-rc.6-nginx1.31.11` removes the
image as well.

## Use it in front of your own

- In `nginx.conf`, give the blocks `api_a`, `api_b` and `mcp_server` the addresses
  of your servers. The `map` of `$api_key` has the key of each model API by the name
  of its block, so that each of them gets its own key only, and the `map` of
  `$api_host` the host name by which it is asked. Write no `proxy_set_header` into a
  location: nginx then leaves out those of the `server` block, and the key of the
  client goes on to the API.
- For a provider on the internet, the location also needs `https` and the check of
  the certificate. The [agent proxy guide](../../docs/guides/agent-proxy.md) has a
  whole configuration, with the terms of the providers for a proxy like this one.
- In `gateway.rb`, give each client the SHA-256 of a key of its own.
- The gateway passes `/v1/responses` and `/mcp` only, and any other path gets 404. The
  defaults of nginx hold for the rest: a request of more than 1 MB gets 413
  (`client_max_body_size`), and an answer ends when nothing of it comes for 60
  seconds (`proxy_read_timeout`).
- The day of a key begins with its first tokens (`period` in `gateway.rb`, in
  seconds). What a key has used is in the memory of nginx: a restart empties it.
  Requests that are under way together can go past the limit, because their tokens
  count when their answers arrive.
- An MCP server that checks access tokens of its own needs the parts of
  [Authorize the calls of MCP tools](../../docs/guides/mcp-tool-authorization.md).
- `test/t/cases/home_gateway.rb` tests the same rules, with streams, limits and
  refusals, on every change of ngx_mruby.

## Files

[`compose.yaml`](compose.yaml) starts the image.
[`nginx.conf`](nginx.conf) has the gateway and the stand-ins, with
[`stand_in_mcp.rb`](stand_in_mcp.rb) for the MCP server.
[`gateway.rb`](gateway.rb) has the rules, and
[`ask.sh`](ask.sh) and [`mcp.sh`](mcp.sh) send the requests.

```ruby title="gateway.rb"
# The rules of the gateway: which model API gets a request, how many tokens a
# key may use, and which MCP tools a client sees and may call. nginx.conf runs
# this file as the access handler, and nginx reads it for every request, so a
# changed line decides from the next request on, without a reload. To change it,
# write a new file and rename it over this one with mv: then no request reads a
# file that is written in half.

# Model => the upstream block of the model API that gets its requests.
models = {
  "model-a" => "api_a",
  "model-b" => "api_b",
}

# What each key may use in a period of so many seconds. The period starts with
# the first tokens of the key, and one that has begun keeps its length when the
# line changes. A request is refused when the answers before it have used that
# much, so requests that are under way together can go past the limit.
limits = {
  "tokens" => 200,
  "period" => 86400,
}

# Client => the tools of the MCP server that it sees and may call.
tools = {
  "reader" => %w[search fetch],
  "writer" => %w[search fetch write],
}

# SHA-256 of a key => the client that has the key. These two keys are for a
# trial only. For keys of your own, write the SHA-256 here, and not the key.
clients = {
  Digest::SHA256.hexdigest("local-reader") => "reader",
  Digest::SHA256.hexdigest("local-writer") => "writer",
}

r = Nginx::Request.new
scheme, key = r.headers_in["Authorization"].to_s.split(" ", 2)
digest = Digest::SHA256.hexdigest(key.to_s)
client = clients[digest] if scheme == "Bearer"
if client.nil?
  r.headers_out["WWW-Authenticate"] = "Bearer"
  return Nginx.return(Nginx::HTTP_UNAUTHORIZED)
end

# A request to a model API. The filters of its location add the tokens of the
# answer to the count of the key. To let a request pass, the script names its
# upstream block at the end, here and for the MCP server.
if r.uri != "/mcp"
  count = "tokens:#{digest}"
  if Nginx::SharedDict["home_gateway"].get(count).to_i >= limits["tokens"]
    return Nginx.return(Nginx::HTTP_TOO_MANY_REQUESTS)
  end

  model = r.body_json("model", reject_case_variants: true) rescue nil
  return Nginx.return(Nginx::HTTP_FORBIDDEN) if models[model].nil?

  raise ArgumentError, "the period is a number of seconds" unless limits["period"] > 0

  r.store[:count] = [count, limits["period"]]
  Nginx::Var.new.upstream = models[model]
  return
end

# A request to the MCP server, whose headers agree with its body.
mcp = Nginx::MCP::Request.current
return unless mcp.check

# A call of a tool that the client does not have ends here, with 403. Any
# other call goes on to the server. The policy is made for each request,
# because the table may have changed since the last one.
policy = Nginx::MCP::Policy.new(tools)
if %w[tools/call server/discover].include?(mcp.rpc_method)
  Nginx::Var.new.upstream = "mcp_server" if policy.check(client, mcp)
  return
elsif mcp.rpc_method != "tools/list"
  return Nginx::MCP.method_not_found
end

# The list of tools: ask the server, in JSON or in an SSE stream, and answer
# with the tools of the client. The list depends on the key, so it is private.
names = %w[Content-Type Accept MCP-Protocol-Version Mcp-Method]
res = Nginx::Async::HTTP.sub_request("/_tools",
  method: "POST",
  headers: names.map { |name| [name, r.headers_in[name]] }.to_h,
  body: r.body)
answer = JSON.parse(res.body) rescue
  Nginx::MCP.sse_message(res.body, mcp.id)
list = answer["result"] if answer.is_a?(Hash)
unless list.is_a?(Hash) && list["tools"].is_a?(Array)
  return Nginx::MCP.answer(502, Nginx::MCP::SERVICE_UNAVAILABLE,
    "The MCP server gave no list of tools")
end
list["tools"] = list["tools"].select do |tool|
  policy.allow?(client, tool["name"])
end
list["cacheScope"] = "private"
Nginx::MCP.reply(200, JSON.generate(
  "jsonrpc" => "2.0", "id" => mcp.id, "result" => list), "ok")
```

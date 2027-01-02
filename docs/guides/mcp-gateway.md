# Protect an MCP service with nginx

New in v3.0.0; you can try it in the pre-releases since v3.0.0-rc.4. An
operator who runs an MCP service behind nginx wants the same checks in front of every tool:
that the request is what its headers say, a limit per caller, a stop to an
agent that repeats a call in a loop, a cache of the tool list, a log line
per call without what the user typed, and an answer that an MCP client
understands when the service is slow or down. `Nginx::MCP`, a gem of Ruby in
the default build, gives these parts to the operator's handlers, for the
Streamable HTTP transport of MCP revision 2026-07-28.

## What v2 cannot do

On v2, a script reads the JSON-RPC body only as a Ruby String of the whole
body (`Nginx::Request#body`, at most 10 MiB, and `nil` once nginx has
written the body to a temporary file), and parses it whole with
`JSON.parse`. Ruby globals count the calls of one worker only, so a limit
per caller is as many limits as there are workers; a count that every
worker shares needs mruby-localmemcache of the default build of v2, a
store of its own in a memory-mapped file, outside nginx's shared memory
and configuration. A log handler runs after
`access_log`, so it cannot put the tool into the line of the request. A
chunked answer of `tools/list` passes the body filter unread. A refusal is
nginx's HTML page, or a JSON body from an `error_page` location for each
status.

## What v3 gives

The location that relays the service reads the body, runs the checks in an
access handler, reads the answers of the service with a body reader, and
writes the log line after a log handler:

- `Nginx::MCP::Request#check` compares the headers `MCP-Protocol-Version`,
  `Mcp-Method` and `Mcp-Name` with the JSON-RPC body, as the specification
  asks of a server that reads the body, and answers a disagreement with 400
  and the error -32020 (`HeaderMismatch`). A protocol version that the
  endpoint does not accept gets 400 and -32022 with the versions that it
  accepts. The values come from `Nginx::Request#body_json`, without a Ruby
  String of the whole body.
- `Nginx::MCP::Limit` counts the calls of a principal to one tool in a
  [shared dictionary](../directives/README.md#mruby_shared_dict), so that
  every worker of one nginx counts together, and answers 429 with
  `RateLimit`, `RateLimit-Policy` and `Retry-After`
  (draft-ietf-httpapi-ratelimit-headers-12).
- `Nginx::MCP::Repeat` refuses a `tools/call` that a principal repeats with
  the same tool and arguments too often, with 429. It counts a SHA-256 of
  them: the arguments are not kept.
- `Nginx::MCP::Cache` answers `server/discover` and `tools/list` while an
  earlier answer of the service is fresh, for the `ttlMs` of that answer.
  An answer with `cacheScope: "private"` is returned only to requests with
  the same token. `Nginx::MCP.read_response`, the code of the body reader,
  keeps the answers, in JSON or in an SSE stream.
- `Nginx::MCP.log_variables`, in a log handler, assigns the method, the
  tool, the client and the result to variables that `access_log` writes.
  The values of the arguments and the content of the results are not
  among them.
- `Nginx::MCP.unavailable` answers a JSON-RPC error with `Retry-After`:
  504 when the service sends no response header within
  [the first-byte timeout](first-byte-deadline.md), 502 when it cannot be
  reached, and 503 when the operator takes it down.

[Nginx::MCP](../class_and_method/README.md#nginxmcp-module) in the Ruby
reference has every method, its arguments and the codes of the errors.

## The sample

The gateway listens on 18239 in front of an MCP service on 18243; in the
test, a stand-in of a document service with the read tool
`search_documents` and the write tool `write_note` answers there
(`mcp_backend.rb` in the test files). The access handler checks the
request, takes the principal from the subject of the token, applies a limit
of 5 requests per principal and tool in each hour and refuses a third
identical call within a minute, then answers `tools/list` from the cache
while it can. `/_validate` stands in for the introspection endpoint of an
authorization server; in a deployment, that location proxies to it.

```sample
label: development
case: test/t/cases/mcp_gateway.rb
conf: test/conf/conf.d/104-mcp-gateway.conf
script: test/html/mcp_gateway_access.rb
script: test/html/mcp_validate.rb
request: test/html/mcp_gateway.request
response: test/html/mcp_gateway.response
```

The request names `write_note` in `Mcp-Name` and calls `search_documents`
in its body, as a gateway that routed or authorized on the header alone
would let through: the gateway answers 400 with the error -32020 before it
asks for the token. The case sends this request and compares the answer
with the response above. It also checks, on the same configuration:

- A call whose headers agree with its body reaches the service, also with
  `Mcp-Name` in the Base64 form `=?base64?...?=`. A missing or different
  `Mcp-Method`, `Mcp-Name` or `MCP-Protocol-Version` gets 400 and -32020,
  a version other than 2026-07-28 400 and -32022, and a body that is not
  JSON 400 and -32700.
- The sixth call of a principal to one tool gets 429 with
  `RateLimit-Policy: "mcp";q=5;w=3600`, `RateLimit: "mcp";a=0;w=SECONDS`,
  `Retry-After` and the error -31001. The limit holds across the four
  workers of one nginx: of 40 calls sent at the same time, 10 pass.
- The third call with the same tool and arguments, also in another order
  of their keys, gets 429 and -31002, and the access log has a line for
  each call with the method, the tool, the client and the result, and no
  value of the arguments.
- Two requests of `tools/list` within the `ttlMs` of the answer reach the
  service once, and the second gets the result of the first with its own
  `id`. An answer with `cacheScope: "private"` is not returned for another
  token, and an answer in an SSE stream is returned as JSON from the cache.
- A service that sends nothing for 5 seconds gets 504 after the first-byte
  timeout of 1 second, a service that closes the connection 502, and the
  location that takes the service down 503, each with `Retry-After` and the
  error -31003.

The access log of the sample writes, for a call that the gateway refused
as repeated:

```text
POST /mcp 429 method=tools/call tool=search_documents client=example-agent/1.0.0 result=-31002 cache=-
```

## What to keep in mind

- The principal comes from the token, never from a header that the client
  sets. `auth_request` runs after the mruby access handlers, so its
  variables are not set yet when the checks run: validate the token in the
  access handler, with `Nginx::Async::HTTP.sub_request` to a location that
  asks the authorization server, as the sample does, or in an earlier
  handler that keeps the subject in `Nginx::Request#store`.
- `check` compares `Mcp-Method`, `Mcp-Name` and `MCP-Protocol-Version`. It
  does not compare the headers `Mcp-Param-*`, which depend on the
  `x-mcp-header` marks of each tool: the service that reads the body
  checks them. Pass them on unchanged.
- `check` takes a POST only, and answers 405 to another HTTP method: MCP
  2026-07-28 sends every request as a POST, and the parts have no body to
  check in a GET or a DELETE of an earlier revision.
- `check` takes a body of the type `application/json` in UTF-8 without a
  `Content-Encoding`, and refuses another with 415: a service that follows
  another `charset` would read another text than the gateway.
- `check` refuses with 400 and -32700 a body in which a name that the parts
  read appears twice, or also in another case (`"name"` and `"Name"`) or with a
  NUL after it (`"name\u0000"`): some
  readers of JSON ignore the case of names, or end a name at a NUL, and the
  service would then run
  another request than the one that the gateway checked. Other names, such
  as those of the arguments, may differ only in case.
- The parts read the body and the headers of a request, and not the query of its
  URL, which `proxy_pass` sends on. When the service takes a setting from there
  that the gateway has to decide about, check it in the access handler, or drop
  the query with `set $args "";` in the location.
- A request of revision 2025-11-25 or older carries headers that no
  server has checked against its body. With the default versions, `check`
  refuses it with -32022, as the specification asks of an intermediary
  that applies a policy on the headers, and a request without any version
  with -32020, as a server that does not serve clients older than
  2025-06-18 does. An endpoint that still serves such clients lists their
  versions (2025-03-26 for a request without any version); the parts then
  decide them from the body alone, and the service keeps its own handling
  of `Mcp-Session-Id`.
- The counts and the cache live in the shared memory of one nginx. Several
  nginx servers count apart, and these parts have no limit across them. An
  access handler can ask a service that counts for all of them, when it speaks
  HTTP ([Call an HTTP API from a handler](http-api.md)). Redis without blocking
  the worker, in which an access handler could keep such a count, is
  [designed and not built](../proposals/worker-timers.md). These parts themselves
  have no design for a count that servers share.
- The windows of a limit are fixed and end on the hour (or on the minute,
  for a window of 60 seconds): a principal can send up to twice the limit
  around the end of a window.
- Size the zone of a limit for the counts of every principal in a window,
  and declare it without `evict`, so that no count goes away before its
  window ends ([mruby_shared_dict](../directives/README.md#mruby_shared_dict)).
  A principal has one count for each tool or method that it names, whether the
  service has the tool or not, and one more; a count takes 256 bytes. The
  first 100 names in a window count apart, and those after them share one
  count, so that one principal takes up to 26 KiB. To count only the tools
  that exist, call `Nginx::MCP::Policy#check`
  ([the second guide](mcp-tool-authorization.md)) before the limit.
  When the zone has no room, `Limit#check` refuses the call with 503 and
  -31003 and logs it at the level `error`: the limit holds. The keys of
  `Repeat` come from the arguments, so its zone is a separate one with
  `evict`; when that zone has no room, `Repeat#check` lets the call
  through and logs it.
- `Repeat` compares arguments of up to 1000 values whatever the order of
  their keys, and larger ones as the client wrote them, so that a large body
  does not keep the worker busy.
- The body reader keeps each answer of the service in memory up to its
  `max_size`, the results of `tools/call` included, to read the code of
  its error. It reads a JSON answer where nginx keeps it, without a Ruby
  String of the whole body, but an answer in an SSE stream is parsed in
  Ruby, event by event. The location sets
  `proxy_set_header Accept-Encoding "";`, as the reader does not decode a
  compressed answer, which it records as `unread`.
- The cache keeps only answers with the status 200 whose result is
  complete and has a `ttlMs` above 0 and a `cacheScope`, and that are not
  larger than its `max_size` (64 KiB by default). It sets `ttlMs` of an
  answer from the cache to the milliseconds that are left. A retry with
  `inputResponses` or `requestState`, and a request without an `id`, are
  not cached. The key holds the server name and port, the host, the path and
  the query of the request, so that two services of one nginx, and two hosts
  of one `server` block, can share the dictionary; give `namespace` to tell
  apart services that share all of them, or answers that depend on another
  header, or on what the client says of itself in `params._meta`.
- The client chooses the host and the query of its request, so its requests
  can make more than one entry of the same answer. Declare the zone of the
  cache with `evict`, and call the limit before the cache, as the sample
  does.
- `clientInfo` is what the client says of itself. Write it to the log, and
  do not decide with it.
- The codes -31001, -31002 and -31003 are those of these parts, outside the
  range that JSON-RPC 2.0 reserves, as MCP 2026-07-28 asks of codes that it
  does not define.

## What comes next

These parts are for an operator who runs the MCP service. For an operator
who puts nginx in front of MCP servers that others run,
[Authorize MCP tools per tenant](mcp-tool-authorization.md) adds the parts
that decide which tenant may call which tool, check `Mcp-Param-*`, stop a
tool whose definition changed in the answer of `tools/list`, and answer a
refusal with the headers that MCP authorization asks for.
[Show each MCP client its own tools](mcp-tool-profiles.md) lists other tools of
one service for each client.
[The design of the parts](../proposals/archive/mcp-gateway.md) and
[the list of uses](edge-control.md) say what is planned and in which
order. Routing the tools of one endpoint to several backends is not part
of them, and no test runs it: [the routing guide](routing.md) chooses a
backend from request data.

# Proposal: the MCP gateway parts (`Nginx::MCP`)

Status: done. Decided on 2026-12-20 as the first of the four capabilities
that item 20 of section 7 of [the v3 plan](../v3-plan.md) adds before
`v3.0.0-rc.4` (step 9 of section 6 of the plan), and built in two parts.
Part A (section 3), for operators who run their own MCP service behind
nginx, is on `next` since #1034; part B (section 4), for operators who put
nginx in front of MCP servers that others run, is on `next` since #1038,
which moved this proposal here. The content is now in the gem
`mrbgems/mcp`; in its tests, `test/t/cases/mcp_gateway.rb` (section 3.7)
and `test/t/cases/mcp_tool_authorization.rb` (section 4.5); in the guides
[Protect an MCP service with nginx](../../guides/mcp-gateway.md) and
[Authorize MCP tools per tenant](../../guides/mcp-tool-authorization.md);
and in the reference
[Nginx::MCP](../../class_and_method/README.md#nginxmcp-module), which fixes
the names of the methods and the codes of the errors: -31001 (the limit of
section 3.2), -31002 (the repeated calls of section 3.3), -31003 (the
answers of section 3.6), -31004 and -31005 (the 401 and the 403 with
`insufficient_scope` of section 4.1), -31006 (the refusals of the policy
and of the tenant check of section 4.2) and -31007 (the refusals of the
pinning of section 4.3). The uses
[loop and burst protection](../edge-control.md#mcp-burst-control),
[interaction trajectories](../edge-control.md#mcp-trajectory-logging) and
[MCP tool authorization and tenant validation](../edge-control.md#mcp-tool-authorization)
of the ledger are at `next`. This document keeps the design and its
reasons.

## 1. What it is for

An operator who runs an MCP service behind nginx wants the protocol
checks, the limits per caller, the detection of repeated calls, the cache
of the discovery answers, a record without the values of the arguments,
and well-formed answers when the service is slow or down, without writing
each of them in the service. An operator who puts nginx in front of MCP
servers that others run wants, in addition, to decide which tenant may
call which tool, to stop a tool whose definition changed, and to keep the
clients' tokens away from those servers. The parts let the operator's
Ruby code do this in nginx, before a request reaches a backend, and
answer as the MCP specification asks.

The parts target the Streamable HTTP transport of MCP revision 2026-07-28.
In that revision each JSON-RPC request is its own POST, the client mirrors
`method` into the header `Mcp-Method` and, for `tools/call`,
`resources/read` and `prompts/get`, the name of the tool or prompt or the
URI of the resource into `Mcp-Name`, and a server that reads the body must
refuse a request whose headers disagree with it. A gateway can rely on the
headers once the check of section 3.1 has passed.

The policy itself (the limits, which tenant may call which tool, which
backend serves it) stays in the operator's script. The gem gives the
checks and the answers that every such policy needs, so that the script
states only the policy.

## 2. Form

- A Ruby library, bundled as one mrbgem under `mrbgems/` and built into
  the default build of `next`. Its namespace is `Nginx::MCP`.
- No new C. It is built on what `next` has: `Nginx::Request#body_json`
  (one value of the JSON request body, read in C), the body reader
  (`mruby_output_body_reader`, which reads a whole response, chunked
  included, while its bytes go on unchanged), `Nginx::Request#store` (the
  principal and tenant of a request across its handlers), the shared
  dictionary (`Nginx::SharedDict`), the output of a handler with the status
  that it sets, log handlers that run before `access_log`, `mruby_variable`
  and `mruby_upstream_first_byte_timeout`.
- The operator's script calls the parts from its own handlers. The pull
  requests that implement them fix the names of the methods and document
  them in `docs/class_and_method/`.

## 3. Part A: for operators who run their own MCP service

### 3.1 A1. The check of a request

- The check compares the headers with the JSON-RPC body (the next item
  says which of them part A compares): `Mcp-Method` with `method`; `Mcp-Name` with `params.name` (`params.uri` for
  `resources/read`) for `tools/call`, `resources/read` and `prompts/get`;
  `MCP-Protocol-Version` with the protocol version in `params._meta`
  (`io.modelcontextprotocol/protocolVersion`); and each `Mcp-Param-{Name}`
  with the value in `params.arguments` at the property that the tool's
  `inputSchema` marks with `x-mcp-header: Name`. A header value of the form
  `=?base64?...?=` is decoded before the comparison, as the specification
  asks of a server that reads the body.
- Part A compares `Mcp-Method`, `Mcp-Name` and `MCP-Protocol-Version`. The
  `Mcp-Param-*` headers depend on the `x-mcp-header` marks of each tool,
  which part A does not keep; part A passes them on, and the operator's
  service, which reads the body, checks them as the specification asks.
  Part B adds the check of `Mcp-Param-*` with the marks that section 4.3
  records.
- A disagreement, or a required header that is missing, is answered with
  400 and the JSON-RPC error -32020 (`HeaderMismatch`).
- A protocol version that the operator does not accept is answered with
  400 and the JSON-RPC error -32022 (`UnsupportedProtocolVersionError`),
  with the list of the versions that it accepts.
- A request of revision 2025-11-25 or older, or one without the headers,
  carries headers that no server has checked against the body. Its headers
  are not trusted: the operator chooses whether such a request is decided
  from its body alone or refused. The specification asks an intermediary
  that applies policy on the headers to refuse it (SHOULD).

### 3.2 A2. A limit per principal and tool

- The tool of a request of revision 2026-07-28 is taken from `Mcp-Method`
  and `Mcp-Name`, which section 3.1 has checked; for an older revision it
  is taken from the body. The principal is the subject of the verified
  token, which a handler before the check keeps in `Nginx::Request#store`
  or passes on: `auth_request` runs after the mruby access handlers, so its
  variables are not set when the check runs (the guide validates the token
  with `Nginx::Async::HTTP.sub_request` in the access handler).
- The calls are counted per principal and tool in a shared dictionary, so
  that every worker of one nginx counts together.
- Above the limit, the answer is 429 with the headers `RateLimit` and
  `RateLimit-Policy` (draft-ietf-httpapi-ratelimit-headers-12) and
  `Retry-After`, and a JSON-RPC error body. The pull request of part A
  fixes the code of that error and documents it, as it does for the
  errors of sections 3.3 and 3.6, and the test of section 3.7 asserts on
  the status and the body.
- Limit: the count is kept inside one nginx. Counting across several
  needs an external store, which needs the non-blocking socket API, which
  does not exist yet.

### 3.3 A3. The detection of repeated calls

- For a `tools/call`, the gem computes the SHA-256 of the principal, the
  tool and the JSON of the arguments with their keys sorted, and counts it
  in a shared dictionary with a short time to live. The values of the
  arguments are neither stored nor written to a log.
- Above the threshold, the call is refused with 429 and a JSON-RPC error
  that says that it repeats an earlier call.
- Reason: AI clients sometimes repeat a call with the same arguments, and
  the address of the client is that of the server that hosts the AI, so a
  limit per address cannot tell the callers apart.

### 3.4 A4. A cache of the discovery answers

- A body reader reads the answers of `server/discover` and `tools/list`,
  and keeps them in a shared dictionary as their `ttlMs` and `cacheScope`
  of revision 2026-07-28 allow. Only an answer of the service with 200
  whose result is complete (`resultType: "complete"`) is kept; an error
  and an interim `input_required` result, which carries no caching hints,
  are not. Of an answer in an SSE stream, the gem keeps the JSON-RPC
  response, which it takes from the `data:` lines as section 4.3 does.
- While an answer is fresh, nginx returns it as `application/json` without
  asking the service, with the `id` of the current request written into
  the response.
- Only an answer whose `cacheScope` allows it is shared between callers.
  An answer with `cacheScope: "private"` is kept per access token (under a
  digest of the token) and returned only to requests with the same token:
  the specification gives a different access token as a different
  authorization context, which a private answer must not cross (MUST).
- The key holds the method and the parameters that change the result
  (the `cursor` of a page), as the specification asks; a retry that
  carries `inputResponses` or `requestState` is not cached.
- An answer larger than the size that the configuration gives for a cached
  value is not cached.
- In a location that also pins `tools/list` (part B, section 4.3), the
  cache keeps only answers that the pinning has read, and a `tools/list`
  skips the cache while the pinning has no record of the backend or marks
  it as unread. A change of a definition is then found when the cached
  answer expires and the next answer reaches the pinning, within the
  `ttlMs` that the service gives.

### 3.5 A5. A record of MCP without the values of the arguments

- A log handler, which runs before `access_log`, puts into variables that
  `mruby_variable` declares: the method, the tool, the name and the version
  of the client, the result of JSON-RPC (the code of an error), the HTTP
  status and the time. `access_log` writes them, and `ngx_otel_module`
  sends them as attributes.
- The values of the arguments and the content of the results are not
  written.

### 3.6 A6. The answers when the service is slow or down

- `mruby_upstream_first_byte_timeout` gives up on a service that sends no
  response header in time.
- Each case keeps its HTTP status: 504 when the first-byte deadline or
  another upstream timeout passes, nginx's 502 when the service cannot be
  reached, and 503 when the operator's handler refuses calls, for example
  while the service is taken down. Each is answered with a JSON-RPC error
  body and `Retry-After`. Revision 2026-07-28 does not say which status an
  intermediary returns in these cases.

### 3.7 The acceptance test of part A

- The limit holds across several workers (a mode of
  `test/t/cases/_workers.rb`).
- A 429 carries the `RateLimit` headers.
- A repeated call is detected, and the access log has no value of the
  arguments.
- Two requests of `tools/list` within the time to live reach the backend
  once, and a private answer is not returned for another token.
- A slow backend gets a JSON-RPC error with `Retry-After`.
- A disagreement between `Mcp-Method`, `Mcp-Name` or
  `MCP-Protocol-Version` and the body is answered with 400 and -32020; a
  protocol version that the endpoint does not accept with 400 and -32022.

## 4. Part B: for operators who put nginx in front of other MCP servers

Part B comes after part A and builds on its check of a request.

### 4.1 B1. The answers of a refusal

Helpers that write a JSON-RPC error body with the HTTP status that the
handler chooses:

- 401 with `WWW-Authenticate: Bearer resource_metadata="..."`, which tells
  the client where the protected resource metadata is;
- 403 with `error="insufficient_scope"`, the required `scope` and
  `resource_metadata` in `WWW-Authenticate`;
- 404 with the JSON-RPC error -32601 for a method that the endpoint does
  not serve.

### 4.2 B2. The authorization of a tool per tenant

- A helper that decides whether a `tools/call` is allowed, from a Hash
  that the operator passes: for each principal, tenant or profile, the set
  of tools that it may call.
- A check that the argument that carries the tenant (a header, or a path
  in the body that the operator names) equals the tenant of the request,
  so that an agent cannot switch tenants through an argument.
- A tool that the policy does not allow, and an argument that names
  another tenant, are answered with 403 and a JSON-RPC error body. The
  implementing pull request fixes the code of that error and documents it,
  and the test of section 4.5 asserts on the status and the body.

### 4.3 B3. Pinning the answer of `tools/list`

- A body reader reads the answer of `tools/list`. Only an answer counts
  that the backend gave with 200 to a request that passed the checks of
  sections 3.1 and 4.2. When its JSON-RPC response has `result.tools`,
  the tools are pinned as below; when it cannot be read, the backend is
  marked as unread (below). Any other response (a refusal of the gem, a
  502 of nginx, a JSON-RPC error of the backend) changes no record and no
  mark, so that a malformed request of one client cannot stop the calls
  of another.
- The answer is either `application/json` or an SSE stream
  (`text/event-stream`). In a stream, notifications may come before the
  response; the gem takes, from the `data:` lines in Ruby, the event whose
  JSON-RPC message has `result` or `error` and the `id` of the request; a
  stream without that event changes no record and no mark. The location
  sets `proxy_set_header Accept-Encoding "";`, so that the
  answer is not compressed, and a `max_size=` of the body reader above the
  answers that it expects.
- For each tool it takes the definition (`name`, `title`, `description`,
  `icons`, `inputSchema`, `outputSchema`, `annotations`), writes it as JSON
  with its keys sorted, and computes its SHA-256 with the bundled `Digest`.
  `title` and `icons` are what a client shows to the user who approves a
  call, so a change of them counts.
- It compares the digest with the one that a shared dictionary keeps for
  that tool. The key is the backend and the name of the tool, and also the
  profile or the tenant when the operator's policy gives them different
  sets of tools: tool names are unique only within one server, and the set
  of tools may vary with the authorization of the request. A tool seen for
  the first time is recorded, with its `x-mcp-header` marks, with which
  part B checks the `Mcp-Param-*` headers of its calls (section 3.1).
  A tool whose digest changed is marked as stopped.
- Each page of a paginated answer (`nextCursor`) is read and pinned on its
  own.
- When such an answer with 200 cannot be read (larger than `max_size`,
  compressed, not JSON), the backend is marked as unread, its
  `tools/call` requests are refused until an answer of `tools/list` has
  been read, and the gem logs the reason: the configuration
  (`max_size=`, `Accept-Encoding`) has to be corrected.
- A `tools/call` of a stopped tool or of an unread backend is answered
  with 403 and a JSON-RPC error body, as in section 4.2.
- A `tools/call` of a tool that no answer has shown, to a backend whose
  answer of `tools/list` has not been read since the records were emptied,
  is answered with 400 and -32020 (`HeaderMismatch`): without the
  definition, the gem cannot check the `Mcp-Param-*` headers, and on that
  error the specification asks a client to call `tools/list` again and
  retry. The answer of that `tools/list` records the tools of the backend.
  This is how the records come back after a restart of nginx, which
  empties the shared dictionary (a reload keeps a zone of the same name
  and size). Once an answer of the backend has been read from its first
  page (a request without a cursor) to its last (the page without
  `nextCursor`), a tool that it does not list is
  answered with 403, as in section 4.2, so that a client does not call
  `tools/list` again for a tool that the backend does not have; before
  that, such a tool may be on a page not read yet, and gets 400 and
  -32020, also after a last page that a client reads alone when it is in
  the middle of its pages at a restart. A tool with an `x-mcp-header`
  mark that the specification makes invalid, which a client excludes, is
  recorded as not valid and its calls get 403, as a stopped tool's do.
- The zone is configured without `evict` and sized for the tools, so that
  no record is dropped while nginx runs. When the zone is full and a
  record cannot be written, the gem logs it and marks the backend as
  unread, so that its calls are refused rather than let through
  unchecked.
- The body reader runs its code at the end of the response, before the
  last bytes reach the client, so the mark is in place before the agent
  that got the list sends its next request. The answer of `tools/list`
  itself goes on unchanged.

### 4.4 B4. Credentials toward the backend, and the resource metadata

These are configuration examples, not new APIs:

- The client's token does not go on to the backend: the configuration
  replaces it with a token that the Ruby code chooses for the backend. The
  specification forbids an MCP server to accept or pass on a token that
  was not issued for it.
- A location of the configuration serves
  `/.well-known/oauth-protected-resource`, and its form with the path of
  the MCP endpoint.

### 4.5 The acceptance test of part B

The pull request of part B adds a test with two tenants and read and write
mock tools behind a stand-in MCP server:

- An agent that may only read is refused the write tool.
- An argument cannot switch the tenant.
- After the description of a tool changes in the answer of `tools/list`, a
  `tools/call` of that tool is refused, with an answer of `tools/list` in
  JSON and with one in an SSE stream.
- An allowed call reaches the allowed backend, once.
- A malformed `tools/list` of one client, and an error answer of the
  backend, do not stop an allowed `tools/call` of another client.
- After the records are emptied, a `tools/call` is answered with 400 and
  -32020, and the call succeeds after a new `tools/list`; a tool that the
  backend does not list is then answered with 403.
- A 401 carries `resource_metadata`.

## 5. What it leaves out

- An OAuth authorization server and the issue of tokens.
- The validation of a JWT. Until the signature verification API (step 9d
  of section 6 of the plan) exists, the access handler validates a token
  with `Nginx::Async::HTTP.sub_request` to a location that asks the
  authorization server to validate or to introspect it (`auth_request`
  runs after the mruby access handlers, section 3.2).
- Routing by the sessions of the revisions up to 2025-11-25
  (`Mcp-Session-Id`): such a request, once the operator has decided it
  (section 3.1), is relayed without routing by its session.
- Combining several MCP servers into one and renaming their tools: that
  would rewrite the body of `tools/list`, which the ledger of
  [edge-control.md](../edge-control.md) leaves to a backend MCP server.
- The inspection of the results of `tools/call` and of the responses
  other than the answers that sections 3.4 and 4.3 read. It comes after
  steps 9b and 9c of the plan (`sub_request` with a method, a body and
  headers, and the event filter that changes events).
- Keeping in the gateway anything made from what users type (search
  terms, free text), such as embeddings. Reason: the gateway could then
  not stand in front of a service that has decided to keep nothing of what
  its users type.

## 6. Documentation and measurement in the implementing pull requests

Each of the pull requests of part A and part B adds:

- A guide in English and in Japanese with the four parts that "Presenting
  v3" in `AGENTS.md` asks for: the limit of v2, the configuration of v3,
  an example that the test runs, and the limits. The home page links it.
- `Nginx::MCP` in `docs/class_and_method/`; with part A, the gem in the
  list "Default mrbgems" of `docs/reference/build.md` and of its Japanese
  page, which `site/scripts/check-reference.mjs` compares with
  `build_config.rb`; and the entry under "New features" of the release
  notes of v3.0.0, in `docs/releases/v3.0.0.md` and
  `docs/releases/v3.0.0.ja.md`.
- The performance comparison of "Design principles" in `AGENTS.md`:
  `mrbgems/` is an input of the measured binary.

## 7. Sources

Read on 2026-12-20:

- [MCP Streamable HTTP, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http):
  the headers `Mcp-Method`, `Mcp-Name`, `MCP-Protocol-Version` and
  `Mcp-Param-*`, the Base64 form of their values, the check of a server
  that reads the body (400 and -32020), an unsupported version (400 and
  `UnsupportedProtocolVersionError`), an unknown method (404 and -32601),
  the two content types of an answer, and the note that an intermediary
  that applies policy on the headers should refuse a request of an older
  version or without the headers.
- [MCP schema, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/schema):
  the code -32022 of `UnsupportedProtocolVersionError` and its list of
  supported versions.
- [MCP caching, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching):
  `ttlMs` and `cacheScope` on `server/discover` and `tools/list`, a private
  answer not shared across authorization contexts, the cache key, and no
  cache of a retry with `inputResponses` or `requestState`.
- [MCP Authorization, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization):
  401 for an invalid token, 403 with `insufficient_scope`, the audience of
  a token, and that an MCP server must not accept or transit any other
  tokens.
- [MCP Authorization Server Discovery, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery):
  `resource_metadata` in `WWW-Authenticate`, and the well-known URIs of the
  protected resource metadata.
- [MCP Tools, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/server/tools):
  the fields of a tool definition, `x-mcp-header`, and that tool names are
  unique only within one server; the set of tools must not change per
  connection, and may change with the authorization of the request.
- [draft-ietf-httpapi-ratelimit-headers-12](https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/)
  (2026-11-20): the fields `RateLimit` and `RateLimit-Policy`, and
  `Retry-After` beside them.
- [Zuplo, rug pulls of remote MCP servers (2026-06-16)](https://zuplo.com/blog/remote-mcp-server-rug-pull):
  pinning a tool definition and blocking on a change is described as the
  right direction, and as something that Zuplo's MCP gateway does not do
  today.

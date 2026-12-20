# Proposal: the MCP gateway parts (`Nginx::MCP`)

Status: decided on 2026-12-20 as the first of the four capabilities that
item 20 of section 7 of [the v3 plan](v3-plan.md) adds before
`v3.0.0-rc.4` (step 9 of section 6 of the plan). The form and the scope
below are decided; nothing of it is implemented. It serves the use
[MCP tool authorization and tenant validation](edge-control.md#mcp-tool-authorization)
of the ledger, whose status stays `designing` until a test runs the recipe
of section 5.

Next step: the pull request that adds the gem of section 2, the test of
section 5 and the documents of section 6. It waits for nothing: every
feature that it builds on is on `next`.

## 1. What it is for

An operator runs several MCP servers, for several tenants, behind one
nginx. Each server should not have to repeat the same checks, and an agent
should not reach a write tool or the data of another tenant by changing a
header, a tool name or an argument. The parts below let the operator's
Ruby code make these checks in nginx, before the request reaches a
backend, and answer a refused request as the MCP specification asks.

The parts target the Streamable HTTP transport of MCP revision 2026-07-28.
In that revision each JSON-RPC request is its own POST, the client mirrors
`method` into the header `Mcp-Method` and the name of the tool or resource
into `Mcp-Name`, and a server that reads the body must refuse a request
whose headers disagree with it. A gateway can rely on the headers once the
check of section 3.1 has passed.

The policy itself (which tenant may call which tool, which backend serves
it) stays in the operator's script. The gem gives the checks and the
answers that every such policy needs, so that the script states only the
policy.

## 2. Form

- A Ruby library, bundled as one mrbgem under `mrbgems/` and built into
  the default build of `next`. Its namespace is `Nginx::MCP`.
- No new C. It is built on what `next` has: `Nginx::Request#body_json`
  (one value of the JSON request body, read in C), the body reader
  (`mruby_output_body_reader`, which reads a whole response, chunked
  included, while its bytes go on unchanged), `Nginx::Request#store` (the
  principal and tenant of a request across its handlers), the shared
  dictionary (`Nginx::SharedDict`) and the output of a handler with the
  status that it sets.
- The operator's script calls the parts from its own handlers. The pull
  request that implements them fixes the names of the methods and
  documents them in `docs/class_and_method/`.

## 3. What it contains

### 3.1 The check of a request

- It compares the headers `Mcp-Method`, `Mcp-Name`, `MCP-Protocol-Version`
  and `Mcp-Param-*` with the JSON-RPC body: `method`, `params.name`
  (`params.uri` for `resources/read`), `id`, and the protocol version in
  `params._meta` (`io.modelcontextprotocol/protocolVersion`). A header
  value of the form `=?base64?...?=` is decoded before the comparison, as
  the specification asks of a server that reads the body.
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

### 3.2 The answers of a refusal

Helpers that write a JSON-RPC error body with the HTTP status that the
handler chooses:

- 401 with `WWW-Authenticate: Bearer resource_metadata="..."`, which tells
  the client where the protected resource metadata is;
- 403 with `error="insufficient_scope"` in `WWW-Authenticate`;
- 404 with the JSON-RPC error -32601 for a method that the endpoint does
  not serve.

### 3.3 The authorization of a tool

- A helper that decides whether a `tools/call` is allowed, from a Hash
  that the operator passes: for each principal, tenant or profile, the set
  of tools that it may call.
- A check that the argument that carries the tenant (a header, or a path
  in the body that the operator names) equals the tenant of the request,
  so that an agent cannot switch tenants through an argument.

### 3.4 Pinning the answer of `tools/list`

- A body reader reads the answer of `tools/list`. For each tool it takes
  the definition (`name`, `description`, `inputSchema`, `outputSchema`,
  `annotations`), writes it as JSON with its keys sorted, and computes its
  SHA-256 with the bundled `Digest`.
- It compares the digest with the one that a shared dictionary keeps for
  that tool. A tool seen for the first time is recorded. A tool whose
  digest changed is marked as stopped, and a later `tools/call` of a
  stopped tool is refused.
- The operator accepts a change by clearing the mark, with a helper of the
  gem.
- The body reader runs its code at the end of the response, before the
  last bytes reach the client, so the mark is in place before the agent
  that got the list sends its next request. The answer of `tools/list`
  itself goes on unchanged.

### 3.5 Credentials toward the backend, and the resource metadata

These are configuration examples, not new APIs:

- The client's token does not go on to the backend: the configuration
  replaces it with a token that the Ruby code chooses for the backend. The
  specification forbids an MCP server to accept or pass on a token that
  was not issued for it.
- A location of the configuration serves
  `/.well-known/oauth-protected-resource`, and its form with the path of
  the MCP endpoint.

## 4. What it leaves out

- An OAuth authorization server and the issue of tokens.
- The validation of a JWT. Until the signature verification API (step 9d
  of section 6 of the plan) exists, the configuration validates a token
  through `auth_request`, with a location that asks the authorization
  server to validate or to introspect it.
- Routing by the sessions of the revisions up to 2025-11-25
  (`Mcp-Session-Id`): such requests are relayed as they are.
- Combining several MCP servers into one and renaming their tools: that
  would rewrite the body of `tools/list`, which the ledger of
  [edge-control.md](edge-control.md) leaves to a backend MCP server.
- The inspection of the bodies of responses. It comes after steps 9b and
  9c of the plan (`sub_request` with a method, a body and headers, and the
  event filter that changes events).

## 5. Acceptance test

The implementing pull request adds a test that runs this recipe, with two
tenants and read and write mock tools behind a stand-in MCP server:

- An agent that may only read is refused the write tool.
- An argument cannot switch the tenant.
- A disagreement between the headers and the body is answered with 400 and
  -32020; a protocol version that the endpoint does not accept with 400
  and -32022.
- After the description of a tool changes in the answer of `tools/list`, a
  `tools/call` of that tool is refused.
- An allowed call reaches the allowed backend, once.
- A 401 carries `resource_metadata`.

## 6. Documentation and measurement in the implementing pull request

- A guide in English and in Japanese with the four parts that "Presenting
  v3" in `AGENTS.md` asks for: the limit of v2, the configuration of v3,
  an example that the test runs, and the limits. The home page links it.
- `Nginx::MCP` in `docs/class_and_method/`, and its entry under "New
  features" of the release notes of v3.0.0.
- The performance comparison of "Design principles" in `AGENTS.md`:
  `mrbgems/` is an input of the measured binary.

## 7. Sources

Read on 2026-12-20:

- [MCP Streamable HTTP, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http):
  the headers `Mcp-Method`, `Mcp-Name`, `MCP-Protocol-Version` and
  `Mcp-Param-*`, the Base64 form of their values, the check of a server
  that reads the body (400 and -32020), an unsupported version (400 and
  `UnsupportedProtocolVersionError`), an unknown method (404 and -32601),
  and the note that an intermediary that applies policy on the headers
  should refuse a request of an older version or without the headers.
- [MCP Authorization, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization):
  401 for an invalid token, 403 with `insufficient_scope`, the audience of
  a token, and that an MCP server must not accept or transit any other
  tokens.
- [MCP Authorization Server Discovery, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery):
  `resource_metadata` in `WWW-Authenticate`, and the well-known URIs of the
  protected resource metadata.
- [MCP Tools, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/server/tools):
  the fields of a tool definition; the set of tools must not change per
  connection, and may change with the authorization of the request.
- [Zuplo, rug pulls of remote MCP servers (2026-06-16)](https://zuplo.com/blog/remote-mcp-server-rug-pull):
  pinning a tool definition and blocking on a change is described as the
  right direction, and as something that gateways do not do today.

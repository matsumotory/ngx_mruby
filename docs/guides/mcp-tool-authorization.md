# Authorize MCP tools per tenant

New in v3.0.0. The parts for MCP are in the pre-releases since v3.0.0-rc.4;
the verification of the access token in the gateway, which the sample uses,
is on `next`, and no pre-release has it yet. An operator who puts nginx in
front of MCP servers that others run wants to decide, before a call reaches
a server, which tenant may call which tool, to stop an agent that names
another tenant in an argument, to stop a tool whose definition the server
changed after the tools were approved, and to keep the clients' tokens away
from the servers. `Nginx::MCP`, the gem of Ruby in the default
build that [Protect an MCP service with nginx](mcp-gateway.md) introduces,
has parts for this as well, for the Streamable HTTP transport of MCP
revision 2026-07-28.

## What v2 cannot do

On v2, a script reads the JSON-RPC body only as a Ruby String of the whole
body and parses it whole with `JSON.parse`, so a check of the tool and of
the tenant argument costs a copy of each call. A refusal is nginx's HTML
page, or a JSON body from an `error_page` location for each status, and
the `WWW-Authenticate` header of a 401 or 403 is written by hand. A chunked
answer of `tools/list` passes the body filter unread, so a change of the
definition of a tool is not seen. Ruby globals keep a record per worker;
a record that every worker shares needs mruby-localmemcache of the default
build of v2, a store of its own in a memory-mapped file, outside nginx's
shared memory and configuration.

## What v3 gives

The access handler validates the token, then calls the parts; the body
reader of the location reads the answers of `tools/list`:

- [`Nginx::Signature::JWT`](../class_and_method/README.md#nginxsignaturejwt)
  verifies an access token that is a JWT in the gateway: its signature with
  the public keys that the authorization server publishes, that it was issued
  for this gateway, and that it has not expired. The keys come over a
  location and stay in a
  [shared dictionary](../directives/README.md#mruby_shared_dict), so the
  authorization server gets no request for each call of a tool.
- `Nginx::MCP.unauthorized` answers 401 with
  `WWW-Authenticate: Bearer resource_metadata="..."`, which tells the
  client where the protected resource metadata is, and
  `Nginx::MCP.insufficient_scope` 403 with `error="insufficient_scope"`,
  the scope that the request needs and `resource_metadata`, as MCP
  authorization asks. `Nginx::MCP.method_not_found` answers 404 with the
  error -32601 for a method that the endpoint does not serve.
- `Nginx::MCP::Policy` holds the tools that each principal, tenant or
  profile may call, and refuses another `tools/call` with 403 and the error
  -31006. `Nginx::MCP::Request#check_tenant` refuses with 403 and -31006 a
  request whose argument or header names another tenant than that of the
  token.
- `Nginx::MCP::Pin` pins the definition of each tool: the body reader
  `Nginx::MCP.read_response` reads each answer of `tools/list` of the
  server, in JSON or in an SSE stream, and keeps a SHA-256 of the
  definition of each tool in a shared dictionary. A tool
  whose definition differs in a later answer is stopped: its calls get 403
  and the error -31007. The answer itself goes on unchanged. `Pin` also
  checks the headers `Mcp-Param-*` of a call with the `x-mcp-header` marks
  of its definition.
- The token toward the server is the gateway's: `proxy_set_header
  Authorization` sends a token that the Ruby code chooses for the tenant's
  server, so the client's token stays at the gateway, as MCP authorization
  forbids a server to pass on a token that was not issued for it. Two
  locations serve the protected resource metadata (RFC 9728), at the path
  of the MCP endpoint and at the root.

[Nginx::MCP](../class_and_method/README.md#nginxmcp-module) in the Ruby
reference has every method, its arguments and the codes of the errors.

## The sample

The gateway listens on 18270 in front of the MCP servers of two tenants,
`tenant-a` and `tenant-b`; in the test, stand-ins on 18272 answer for
them, each with the read tool `search_documents` and the write tool
`write_note`, whose argument `tenant` is mirrored into the header
`Mcp-Param-Tenant` (`mcp_tenant_backend.rb` in the test files). The
stand-in of `tenant-a` answers `tools/list` in JSON in two pages, and that
of `tenant-b` in an SSE stream. A reader may call `search_documents`, and
a writer `write_note` as well; a reader that calls `write_note` gets 403
with `insufficient_scope` and the scopes `mcp:read mcp:write`, so that its
client can ask for them. The tenant and the scopes are the claims `tenant`
and `scope` of the access token, a JWT. `/_jwks` fetches the public keys of
the authorization server, whose stand-in on 18272 publishes the key of the
test; no test runs a real authorization server.

```sample
label: development
case: test/t/cases/mcp_tool_authorization.rb
conf: test/conf/conf.d/111-mcp-tool-authorization.conf
script: test/html/mcp_tool_authorization.rb
request: test/html/mcp_tool_authorization.request
response: test/html/mcp_tool_authorization.response
```

The request comes from a reader of `tenant-a` and names `tenant-b` in the
argument `tenant` and in `Mcp-Param-Tenant`: the gateway answers 403 with
the error -31006, and the server of `tenant-b` gets nothing. The case puts
a token made at run time in place of `TENANT_A_READER_TOKEN`, sends the
request and compares the answer with the response above. It also checks,
on the same configuration:

- A request without a token gets 401 with
  `WWW-Authenticate: Bearer resource_metadata="http://127.0.0.1:18270/.well-known/oauth-protected-resource/mcp", scope="mcp:read"`
  and the error -31004, a token that the validation refuses the same with
  `error="invalid_token"`: one for another audience, from another issuer,
  expired, that is no access token (`typ` is not `at+jwt`), or whose signature
  is not good. A token without the scope `mcp:read` gets 403 with
  `error="insufficient_scope"` and -31005, and a method other than
  `tools/list` and `tools/call` gets 404 and -32601. Both locations of the
  protected resource metadata answer it.
- While the authorization server gives no keys, a call with a token gets 503
  with `Retry-After` and the error -31003, and not 401: a client that gets 401
  would ask for a new token, which cannot be verified either.
- A reader is refused `write_note` with 403, `error="insufficient_scope"`,
  `scope="mcp:read mcp:write"` and -31005. A tool that no profile may call
  gets 403 and -31006, and so does a request whose argument `tenant` or
  header `Mcp-Param-Tenant`, also in its Base64 form, names another
  tenant. An `Authorization` header of another scheme than Bearer gets the
  401 of a request without a token.
- An allowed call reaches the server of its tenant once, and the server
  gets the token of the gateway, never the client's.
- After the description of `search_documents` changes in an answer of
  `tools/list`, in JSON for `tenant-a` and in an SSE stream for
  `tenant-b`, its calls get 403 and -31007, while `write_note` still
  passes. A tool whose `x-mcp-header` mark is not a valid header name gets
  403 and -31007 as well, as a client excludes such a tool.
- A malformed `tools/list` of one client and an error answer of the server
  do not stop an allowed call of another client. An answer larger than the
  `max_size` of the body reader marks the server as unread, its calls get
  403 and -31007, and the next answer that can be read lets them pass
  again.
- After the records are emptied, as a restart of nginx does, a call gets
  400 and -32020 until `tools/list` has been read from its first page to
  its last, also after the last page alone, and passes after it; a tool
  that the server does not list then gets 403 and -31007. A missing or
  different `Mcp-Param-Tenant` gets 400 and -32020.
- The cache of `tools/list` of [the first guide](mcp-gateway.md), with a
  namespace for each tenant, answers only while the pinning has read the
  server.

## What to keep in mind

- The tenant and the scopes come from the token, never from a header or an
  argument that the client sets. Validate the token in the access handler,
  before the policy and the pinning (`auth_request` runs after the mruby
  access handlers). Which claim has the tenant depends on the authorization
  server.
- `audience:` is the `resource` of the protected resource metadata, the same
  String. A client reads `resource` there and names it when it asks for a
  token (RFC 8707), and the authorization server writes it into `aud`. MCP
  authorization requires the check: the gateway sends its own token to the
  servers, so without it a token that a user gave to another service would
  open them. When a deployment changes the URL of the endpoint, change both.
- A verified token is accepted until it expires, also after the authorization
  server revoked it. Ask for tokens that live for minutes. Where a revoked
  token must stop at once, or the tokens are not JWTs, ask the introspection
  endpoint (RFC 7662) about each token: it takes the token in a POST, with the
  credentials of the gateway, and answers `active`, the scopes and `aud`,
  which the gateway compares as well. That is one request to the
  authorization server for each call, and no call passes while it is down.
  [Call an HTTP API from a handler](http-api.md) has that call.
- The keys are fetched again after ten minutes, and when a token names a key
  that is not among them.
  [Verify access tokens in nginx](verify-tokens.md) says what to keep in mind
  about the keys, and
  [the reference](../class_and_method/README.md#nginxsignatureremotekeys) what
  each directive of `/_jwks` is for, those of its cache of 10 seconds included.
- The policy decides at the gateway, from the name of the tool. The server
  still decides which objects a call may read or change: the refusal of the
  gateway does not replace that.
- The answer of `tools/list` is not changed: it still lists the tools that
  a profile may not call, which then get 403.
  [Show each MCP client its own tools](mcp-tool-profiles.md) has a gateway that
  lists only the tools of the profile.
- The pinning keeps the first definition of each tool that it reads after
  nginx starts. A server that is already malicious then is not detected;
  the pinning detects a change. A stopped tool stays stopped until the
  records are emptied, which a restart of nginx does (a reload keeps a zone
  of the same name and size); there is no method that accepts a new
  definition while nginx runs.
- Size the zone of the pinning for every tool of every server, and declare
  it without `evict`, so that no record goes away. When a record cannot be
  written, the server is marked as unread and its calls are refused rather
  than let through unchecked; the error log says why.
- The body reader keeps each answer up to its `max_size`. Set it above the
  largest answer of `tools/list`, and set
  `proxy_set_header Accept-Encoding "";`, as the reader does not decode a
  compressed answer: either mistake marks the server as unread.
- In a location that also caches `tools/list`, call `Cache#serve` after
  `Pin#check`, and give each tenant a namespace when the tenants share the
  endpoint: a definition that changes is then seen when the cached answer
  expires, within the `ttlMs` of the server.
- Each server's token is the gateway's secret. The sample reads it from a
  shared dictionary that the test fills; a deployment loads it once per
  worker, for example in `mruby_init_worker`, from a file that only nginx
  reads.
- The codes -31004 to -31007 are those of these parts, outside the range
  that JSON-RPC 2.0 reserves, as MCP 2026-07-28 asks of codes that it does
  not define.

## What comes next

Combining several MCP servers into one endpoint and renaming their tools, and
reading the results of `tools/call`, are not part of these parts.
[The design of the parts](../proposals/archive/mcp-gateway.md) and
[the list of uses](edge-control.md) say what is planned.

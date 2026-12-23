# Show each MCP client its own tools

New in v3.0.0, on `next`; no pre-release has it yet. The provider of an MCP
service often has clients that need different tools of the same data: one
application only searches and fetches documents, an agent works with their
collections and versions, and the service has tools for its operators as
well. A client that gets the whole list gives its model definitions that it
does not use, and can call a tool that was not meant for it. A tool profile
is a named set of the tools of one service. The gateway lists the tools of the
client's profile only, and refuses a call of any other tool. The service
stays one service and does not know the profiles.

## What v2 cannot do

On v2, the body filter replaces a response only when its length is known, so a
list of tools that the service sends chunked, or in a stream of server-sent
events (SSE), reaches the client whole. A handler can ask the service for the
list with a subrequest, but a subrequest of v2 is a GET without a body, and
`tools/list` is a POST with one: the method and the JSON, with the cursor of the
client in it, have to be written in the configuration (`proxy_method`,
`proxy_set_body`). No method of the default build of v2 verifies a signature
that was made with a private key, so another service has to check the access
token and say which client it names.

## What v3 gives

- [`Nginx::MCP::Policy`](../class_and_method/README.md#nginxmcppolicy) holds
  the tools of each profile. The list and the calls are decided by the same
  object: `#allow?` selects the tools to list, and `#check` refuses a
  `tools/call` of another tool with 403 and the JSON-RPC error -31006.
- [`sub_request` with `method:`, `body:` and `headers:`](../class_and_method/README.md#the-options-of-sub_request)
  asks the service for its list from the access handler. The handler has the
  whole answer before the client gets anything, whatever its framing, so an
  answer that it cannot read is refused and not passed on.
- [`Nginx::Signature::JWT`](../class_and_method/README.md#nginxsignaturejwt)
  verifies the access token in the gateway. The profile comes from the route or
  from a claim of a good token, and not from a header that the client writes.
- [`Nginx::MCP::Cache`](../class_and_method/README.md#nginxmcpcache) keeps the
  list in a [shared dictionary](../directives/README.md#mruby_shared_dict) as
  the service gave it, for as long as the service allows. The handler selects
  the tools after it reads the cache, for every request.

## The sample

The gateway listens on 18245 in front of one MCP service, which has seven
tools, and gives them out in two profiles:

- `search` has the tools `search` and `fetch`. A client gets it at the route
  `/mcp/search`, and at `/mcp` when the claim `client_id` of its token is
  `research-app`.
- `documents` has `search_documents`, `get_document` and `list_versions`. A
  client gets it at `/mcp/documents`, and at `/mcp` when its `client_id` is
  `desk-agent`.

No profile has the other two tools, `write_note` and `purge_documents`. In the
test, a stand-in on 18244 answers for the service
(`123-mcp-document-service.conf` in the test files); no test runs a real MCP
client, service or authorization server.

```sample
label: development
case: test/t/cases/mcp_tool_profiles.rb
conf: test/conf/conf.d/122-mcp-tool-profiles.conf
script: test/html/mcp_tool_profiles.rb
request: test/html/mcp_tool_profiles.request
response: test/html/mcp_tool_profiles.response
```

The request asks for the tools at `/mcp` with a token of `research-app`, and
the answer has two of the seven. The case makes the token when it runs, puts it
in place of `RESEARCH_APP_TOKEN`, and compares the response. It also checks, on
the same configuration:

- **The list.** Each client and each route gets its own tools, in the order of
  the service and with their definitions unchanged, whether the service answers
  in JSON or in an SSE stream, with a `Content-Length` or chunked. Each page of
  a list is cut, its `nextCursor` goes on, and a page without a tool of the
  profile is an empty page.
- **The calls.** A call of a tool of the profile reaches the service once, and
  its answer goes on as it is, also an SSE stream. A call of a tool of another
  profile, of no profile, or that the service does not have gets the same
  answer, 403 and -31006 (`The tool is not allowed`), and does not reach the
  service.
- **The profile.** A client without a profile gets 403, and a route without
  one 404, both with a JSON-RPC error with the code -31006. A request without a
  token, or with one that was issued for another endpoint, that has expired or
  that another key signed gets 401 and -31004, with
  `WWW-Authenticate: Bearer resource_metadata="..."` for the endpoint. None of
  them reaches the service.
- **Other methods.** The gateway answers `server/discover` itself, because the
  instructions of the service can name tools that the client does not see. Any
  other method gets 404 and -32601, and a request of a revision of MCP before
  2026-07-28 gets 400 and -32022.
- **An answer that cannot be read.** Broken JSON, a compressed body, the `id`
  of another request, a result without a list of tools, or another status
  without a JSON-RPC error gets 502 and -31003, and the answer has nothing of
  what the service sent. An entry of the list that is no tool is left out. A
  JSON-RPC error of the service goes on with its status and its
  `WWW-Authenticate`. A service that is down or slow gets 502, 503 or 504 with
  -31003 and `Retry-After`.
- **An answer that is too large.** nginx ends the request without a response
  when the list is larger than `subrequest_output_buffer_size`.
- **The cache.** The clients of both profiles together cause one request for
  each page of a list that the service marks as `public`. A list marked as
  `private` is kept for each token, and one without `ttlMs` is not kept.

## What to keep in mind

- The gateway serves revision 2026-07-28 of MCP only. A client of an earlier
  revision gets 400 for each request.
- A route is an address, not a permission. In the sample, each endpoint is a
  resource of its own, with its own metadata, and the token must have the URL
  of the endpoint as its audience. This holds a client to a route only when the
  authorization server decides which client gets a token for which endpoint.
  When it gives every client a token for any of them, choose the profile from
  the token at one endpoint, as `/mcp` does.
- The profile decides from the name of the tool. Which documents a call may
  read stays with the service, and so does the comparison of `Mcp-Name` with
  the body, which MCP asks of every server. The result of a call is not
  changed, so it can name a tool or a resource that the client does not see.
- The gateway sends the token of the client on. This is for a service that
  belongs to the same resource as the gateway and accepts the audience of each
  endpoint. In front of servers that others run, send them a token of the
  gateway, as [Authorize MCP tools per tenant](mcp-tool-authorization.md)
  shows.
- Set `subrequest_output_buffer_size` above the largest page of the list. When
  a page is larger, the error log has `too big subrequest response` and the
  access log the status 000. Give the body reader and the cache the same size:
  a page above one of them is answered, but not cached.
- A change of the tools of the service is seen when the cached list expires,
  after its `ttlMs`. The gateway does not serve `subscriptions/listen` and does
  not announce `listChanged`, so a client asks again after the `ttlMs` of its
  list. The list goes to the client with the `cacheScope` `private`, because it
  depends on the token.
- The handler builds the profiles once per worker. After a change of them,
  reload nginx. A client may then still have an older list, and a call of a
  tool that left its profile is refused.
- The gateway writes the list again as JSON. The values stay the same, except
  that an integer outside 64 bits becomes a floating-point number.
  Notifications that an SSE stream has before the list are dropped.
- The public key comes from a file here, as in
  [Verify access tokens in nginx](verify-tokens.md), which also shows how to
  fetch the keys from the URL of the issuer. With those, rescue
  `Nginx::Signature::Unavailable` and answer 503.
- The codes -31003, -31004 and -31006 are those of `Nginx::MCP`, outside the
  range that JSON-RPC 2.0 reserves, as MCP 2026-07-28 asks of codes that it does
  not define.

## What comes next

Profiles that change the names, the arguments or the results of a tool need an
MCP server for each profile behind the gateway; no recipe shows this yet.
[The list of uses](edge-control.md) says what is planned next, such as reading
a long document in parts.

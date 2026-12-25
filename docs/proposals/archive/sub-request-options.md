# Proposal: a method, a body and headers for `Nginx::Async::HTTP.sub_request`

Status: done. Decided on 2026-12-20 as the second of the four capabilities
of item 20 of section 7 of [the v3 plan](../v3-plan.md) (step 9(b) of
section 6 of the plan), and implemented in one pull request to `next`,
which moved this proposal here. The content is now in the reference
([the options of sub_request](../../class_and_method/README.md#the-options-of-sub_request)),
in the guide
[Call an HTTP API from a handler](../../guides/http-api.md), and in the
entries of [the release notes of v3.0.0](../../releases/v3.0.0.md); the
tests are in `test/t/cases/sub_request_options.rb`, and the performance
comparison has the scenario `sub_request_post`. This document keeps the
design and its reasons. Section 7 says what the implementation found that
the design did not have.

## 1. What it is for

A handler of the AI gateway layer calls other HTTP services before the
request goes upstream: a key service that gives the credential for the
backend, a ledger that records or limits the spending of a tenant, an
external guardrail that checks a prompt, a semantic cache, or the
introspection endpoint of an authorization server (RFC 7662), which takes
the token in a POST with a form body. Each needs a request with a method,
a body and headers that the handler builds.

Before this proposal, Ruby called another service only through
`Nginx::Async::HTTP.sub_request(location, query)`: a GET with query
arguments to a location. The guide
[Authorize MCP tools per tenant](../../guides/mcp-tool-authorization.md)
therefore validates the token with a stand-in that a GET reaches.

The design keeps the way of the plan: the handler calls a location of the
same nginx whose `proxy_pass` names the service, so that nginx's upstream
module does TLS, keepalive, the timeouts, retries and the load balancing,
as OpenResty's `ngx.location.capture` does. The new part is only how the
handler gives the subrequest its method, body and headers.

## 2. What a call without options does

- `Nginx::Async::HTTP.sub_request` is the Ruby method in
  `mrbgems/ngx_mruby_mrblib/mrblib/mrb_nginx.rb`. It turns a Hash query
  into a string with `Nginx::Utils.encode_parameters`, calls the C method
  `__sub_request` and waits in `Fiber.yield`.
- `__sub_request` is `ngx_mrb_async_http_sub_request` in
  `src/http/ngx_http_mruby_async.c`. It refuses a call in an `mruby_set`
  handler, a log handler and the output filters, allocates and checks
  every piece of the wait before it posts the subrequest, and calls
  `ngx_http_subrequest(r, uri, args, &sr, ps, NGX_HTTP_SUBREQUEST_IN_MEMORY)`.
  The post handler `ngx_mrb_async_http_sub_request_done` copies the status,
  the response headers and the body into the module context of the parent
  and marks the record READY; nginx then wakes the parent, and the handler
  resumes in the parent's own run of the phases.
- `ngx_http_subrequest` (the same in nginx 1.30.9 and 1.31.11) makes the
  subrequest with copies of the parent's fields and the method `GET`, and
  posts it; it runs after the calling handler returns. Its fields can be
  changed between the call and that run, which is what lua-nginx-module and
  njs do.
- The subrequest is a GET without a body and without `Content-Length`, and
  has the headers of the client's request.

## 3. The API

### 3.1 Calls

```ruby
# without options: a GET with a query and the headers of the client, without a body
res = Nginx::Async::HTTP.sub_request "/_stock", "item=42"

# new: the call states the whole request
res = Nginx::Async::HTTP.sub_request "/_introspect",
        method: "POST",
        body: "token=#{token}",
        headers: { "Content-Type" => "application/x-www-form-urlencoded",
                   "Authorization" => "Basic #{gateway_credentials}" }

res = Nginx::Async::HTTP.sub_request "/_ledger", "tenant=#{t}",
        method: "PUT", body: JSON.generate(usage),
        headers: { "Content-Type" => "application/json" }
```

The signature is `sub_request(location, query = nil, method: nil, body:
nil, headers: nil)`. The location and the query are as before. The
response is as before: an `Nginx::Async::HTTP::Response` with `status`,
`headers` and `body`, which `Nginx::Async::HTTP.last_response` also
returns.

### 3.2 The options

| Option | Type | When omitted | What it does |
|---|---|---|---|
| `method:` | String | `"GET"` | The method of the subrequest. One of `GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `OPTIONS`, `PATCH`, `MKCOL`, `COPY`, `MOVE`, `PROPFIND`, `PROPPATCH`, `LOCK`, `UNLOCK`, in capitals. |
| `body:` | String | no body; an empty body for `POST`, `PUT` and `PATCH` | The request body, sent with `Content-Length`. |
| `headers:` | Hash | no header | The request headers. A key is a String or a Symbol; a value is a String, an Array of Strings (one field line for each), or `nil` (no field line). |

A call with at least one of the three options is a call with options.
Such a subrequest carries:

- the method of `method:`;
- the headers of `headers:` and no header of the client's request;
- the body of `body:` and never the client's request body, with
  `Content-Length` set to its length.

A call without options makes the subrequest of section 2.

### 3.3 Errors

The method raises before it posts anything, so that a rescued error leaves
no subrequest behind:

- `ArgumentError` for a method outside the list of section 3.2, a header
  name that is empty or not a token of RFC 9110 (section 5.6.2), a header
  value with a byte that RFC 9110 (section 5.5) does not allow in a field
  value (a control character other than horizontal tab, which includes
  CR, LF and NUL), a header `Content-Length` or `Transfer-Encoding`
  (`body:` decides the framing), and an option name other than the three.
  The message names the header, never its value, which can be a
  credential.
- `TypeError` for a method or a body that is not a String, headers that
  are not a Hash, a header name that is neither a String nor a Symbol, and
  a value that is not a String, an Array of Strings or `nil`.
- The errors of today stay: `RuntimeError` in an `mruby_set` handler, a
  log handler and the output filters, and when nginx refuses the
  subrequest.

A subrequest that fails after it was posted (the service cannot be
reached, a timeout) raises nothing, as today: `status` is the status that
nginx ended it with, and the body is empty.

### 3.4 The form of a call before v3.0.0

A Hash that the call gives in the place of the query is still the query,
also without braces (`sub_request "/x", q1: "foo"`): mruby passes it as
the second argument because the Ruby method takes no keyword arguments
(section 5.6). The one difference: a Hash whose keys are only the Symbols
`:method`, `:body` and `:headers` is now the options, and a Hash that has
some of them and other keys raises `ArgumentError`. A call that sent a
query parameter named `method`, `body` or `headers` with a Symbol key
writes the key as a String or passes the query as a String. This goes to
"Behavior changes: read before upgrading" of `docs/releases/v3.0.0.md`.

## 4. How nginx carries it out

### 4.1 The order of the work in `__sub_request`

`__sub_request` takes the location and up to four more arguments, which
the Ruby method passes: the query (or `nil`), the method, the body and
the headers (`nil` when omitted). The steps:

1. The checks of today (the handler can wait, the location is not empty).
2. When options are given: look up the method (4.2), check and copy the
   headers into a header list of the request pool (4.3), and copy the body
   into a buffer of the request pool (4.4). Every allocation and every
   check is done here, before anything is posted, as the function does
   today for the URI, the query and the post handler.
3. `ngx_http_subrequest` with `NGX_HTTP_SUBREQUEST_IN_MEMORY`, as today.
4. When options are given: set the fields of `sr` from step 2. This step
   cannot fail: it only assigns what step 2 prepared. The subrequest has
   not run yet, because nginx runs posted requests after the handler
   returns.

### 4.2 The method

A static table of the fourteen methods holds each name as an `ngx_str_t`
and its constant (`NGX_HTTP_POST` and so on). Step 4 sets `sr->method` to
the constant and `sr->method_name` to the static name, so that nothing is
allocated for the method, and modules that test `r->method` (the proxy
module for `HEAD`, the static module, DAV) see the same method as the
upstream. The proxy module sends `r->method_name` unless the location
sets `proxy_method`.

### 4.3 The headers

Step 2 builds a new `ngx_http_headers_in_t` for the subrequest:

- zeroed, then `content_length_n` (4.4) and `keep_alive_n = -1`, as nginx
  initializes a request, and `headers` a new `ngx_list_t` of the request
  pool;
- for each header of `headers:` in the order of the Hash, a list entry
  with the name and the value copied into the pool (each with a
  terminating NUL, as nginx's own parsed headers have), the lowercase name
  and its hash (`ngx_hash_strlow`);
- for each entry whose name `cmcf->headers_in_hash` knows with a field of
  `ngx_http_headers_in_t` (`Host`, `User-Agent`, `Cookie`,
  `Authorization` and the others), the field points at it, chained through
  `next` for a repeated name, as `ngx_http_process_header_line` does, so
  that `$http_user_agent`, `$http_cookie` and `$proxy_add_x_forwarded_for`
  read what the subrequest carries. The handlers of that hash are not
  called: some of them finalize a request with 400, which must not happen
  to a subrequest.

Step 4 replaces the whole of `sr->headers_in` with the new struct.
`sr->headers_in.server`, which `$host` gives, is the host of a `Host` in
`headers:` and empty otherwise, for which `$host` gives the first name of
the `server` block. The host that the client's request was matched with is
not kept, as none of its headers is: a location that takes over
`proxy_set_header Host $host` sends the name of the call.

### 4.4 The body

Step 2 copies `body:` into one buffer from `ngx_create_temp_buf` (so that
`start` is set, which the upstream module uses to send the body again to
the next server of `proxy_next_upstream`), marks it `last_buf` as nginx
marks the last buffer of a request body, and puts it in a new
`ngx_http_request_body_t`. Step 4 sets `sr->request_body` to it and
`sr->headers_in.content_length_n` to its length; `chunked` stays 0. The
proxy module computes `Content-Length` from that length
(`$proxy_internal_body_length`), and skips any `Content-Length` of the
header list.

Without `body:`, `sr->request_body` is `NULL`, and `content_length_n` is
0 for `POST`, `PUT` and `PATCH` (RFC 9110, section 8.6, asks for
`Content-Length` when the method gives the content a meaning) and -1 for
the other methods, which sends no `Content-Length`.

The body stays in the request pool until the request ends. It is copied
once, because the Ruby String may change or be collected before the
subrequest runs.

### 4.5 The variables

`ngx_http_subrequest` gives the subrequest the array of the parent's
variables (`sr->variables = r->variables`), in which nginx keeps the first
value of a variable. With options, the request headers of the two differ,
so with one array the first of them to use a variable of the headers would
decide its value for both: `$http_cookie` of the client would reach the
service, and `$proxy_add_x_forwarded_for` of the call the upstream and the
access log of the client's request. Two calls of one handler would share
`$http_host` in the same way.

Step 2 therefore allocates an array for the subrequest, of
`cmcf->variables.nelts` values (16 bytes each on a 64-bit system), and
step 4 puts it in place:

- For an element of `cmcf->variables` with `NGX_HTTP_VAR_CHANGEABLE`, which
  `set`, `mruby_set`, `mruby_variable`, `map`, `auth_request_set` and the
  named captures declare, it copies the value of the parent. The operator
  decides these values in the configuration or in Ruby, and the location of
  the service can use them. The value of a `map` of a client's header, or
  of `$host`, is copied too when the parent has computed it; it reaches the
  service only where the location names the variable.
- The value of any other variable is left unset, and nginx computes it from
  the subrequest. `$upstream_*` are not cacheable and read the request that
  uses them, so they were never shared.
- `$request_id` is not changeable either, but it names the request in the
  logs, and a server often sends it to every upstream
  (`proxy_set_header X-Request-Id $request_id`). With a value of its own,
  the service would get another id than the one in the access log of the
  client's request, so the array gets that of the parent, which nginx computes at the call when nothing has used it
  yet. The index of the variable is looked up once for each configuration,
  after nginx has read it (`ngx_http_mruby_init_module`); a configuration
  that does not use the variable has none, and nothing is done.
- An array of its own does not separate what a module keeps elsewhere. The
  realip module writes the address of the client to the connection, which
  the subrequest shares. Its handler also runs in the preaccess phase of a
  subrequest, reads the header that `real_ip_header` names from the headers
  of the subrequest, and leaves the address alone when it already replaced
  it for this request. A call whose `headers:` has that header, to a
  location where `set_real_ip_from` trusts the address of the connection,
  therefore changes the address that `allow` and `deny` check in the
  client's request from the call on, and its `$remote_addr`, unless
  something read that variable before the call: nginx keeps the value that
  it read first. The C code does not change this: the operator chooses both
  the trusted addresses and the headers of the call. The reference has the
  exception, and the `real_ip_header` that turns the module off in the
  location.
- `ngx_http_variables_init_vars` gives the element of a variable that `set`
  declares under a name of a prefix (`$http_NAME`, `$cookie_NAME`,
  `$arg_NAME`) the flags of the prefix, so such a variable is computed again
  as well.
- nginx runs the rewrite directives of the `server` block again for a
  subrequest, with or without options, so a `set` there replaces the value
  that the array starts with.

The index of `r->variables` is that of `cmcf->variables`:
`ngx_http_alloc_request` allocates the one with the number of elements of
the other, and the configuration does not change afterwards. A subrequest
of the subrequest shares the new array, as nginx does.

### 4.6 What does not change

- A call without options (section 2).
- The response: the post handler, the status, the headers, the body in
  memory and the size bound of `subrequest_output_buffer_size`.
- The wait: one subrequest at a time per handler, the refusals in the
  handlers that cannot wait, and the end of a wait through nginx's phase
  checker.
- The variables of a call without options: the subrequest shares those of
  the parent, as every subrequest of nginx does.
- The response framing: the subrequest stays in memory, so its output goes
  to the buffer of the postpone filter and never to the client; the
  `last_buf` of 4.4 marks the end of the request body that the upstream
  module sends, not of a response.

### 4.7 The design principles of `AGENTS.md`

- One `mrb_state` per worker: nothing new is kept in the state. The main
  configuration gets one number, the index of `$request_id` (4.5), set
  before the workers start. What a call needs is in the request pool and in
  the record of the wait, as today.
- No blocking: the subrequest is nginx's, and the proxy module does the
  network I/O through events.
- Nothing fixed is prepared per request: the table of methods is static,
  and the header fields come from `cmcf->headers_in_hash`, which nginx
  builds at configuration time. Per call, only the data of that call is
  copied: the header names and values, the body and the values of the
  variables.
- The existing performance: a call without options takes the path of
  today. The Ruby method adds an `is_a?(Hash)` for the query and, for a
  Hash, three key lookups (section 3.4); the C method reads up to five
  arguments instead of two. The comparison of section 9 measures it.

## 5. Choices and the reasons for them

### 5.1 A call with options carries no header of the client

The three alternatives: the client's headers with those of `headers:`
over them (OpenResty's `headers` option); the client's headers unless
`headers:` is given; or only the headers of `headers:` (chosen).

The services of section 1 are other parties than the client. With the
client's headers, the client's `Authorization`, `Cookie` and any header
that the client chose reach the key service or the guardrail unless the
operator turns them off in the location with `proxy_pass_request_headers
off` and lists every header again. A call that states its headers sends
those and nothing else, so what reaches the service is in the script.
Building a new list is also what makes the subrequest independent of the
client's list (4.3): merging into a copy of the client's list would have
to rebuild that list and every field of `headers_in` that points into it,
as lua-nginx-module does with its own table of header handlers. A script
that wants a header of the client passes it
(`"X-Request-Id" => r.headers_in["X-Request-Id"]`; a `nil` value adds
nothing).

### 5.2 A call with options never forwards the client's body

OpenResty forwards the parent's body only for `PUT` and `POST` unless
`always_forward_body` is set; njs forwards it unless `body` is given. A
body that the call does not state should not reach another service, for
the reason of 5.1, and a body of the client with another method's
`Content-Length` is not what the service expects. A guardrail that needs
the client's body gets it with `body: r.body` (or the part of it that
`Nginx::Request#body_json` gives). Forwarding the client's body without a
copy is left out (section 6).

### 5.3 A fixed list of methods

njs accepts any string as the method, OpenResty a constant of its list.
A fixed list lets the method name be a static string with its constant,
so modules that branch on `r->method` behave as for a client's request,
and a name with a space, CR or LF cannot reach the request line that the
proxy module writes. `CONNECT` and `TRACE` are left out: a subrequest
that tunnels or echoes has no use here, and nginx 1.31 gives a request
with `CONNECT` a handling of its own in its core (the authentication of
such a request reads `Proxy-Authorization`, `ngx_http_proxy_auth`). Another method can be added
later without changing a call.

### 5.4 Refuse, do not escape

OpenResty percent-encodes the bytes of a header name or value that are not
safe. A script builds these headers itself, so a byte that RFC 9110 does
not allow is a mistake of the script or a value that came from a client;
an escaped value is no longer the token or credential that the service
expects, and the request goes out anyway. Refusing with `ArgumentError`
stops the request before it is posted, and the script decides what to
answer.

### 5.5 No limit of its own for the body size

The body is a String that the script already holds; its size is the
operator's choice, and a body copied from the client is already bounded by
`client_max_body_size`. The API adds no limit. nginx applies the
`client_max_body_size` of the location of the subrequest (section 7). The
copy of 4.4 doubles the memory of that body until the request ends, which
the reference notes.

### 5.6 Options as the last positional Hash, not as keyword arguments

A Ruby method with keyword arguments (`**options` or `method:`) gets an
empty Hash from mruby on every call that passes none (`OP_ENTER` in
`mruby/src/vm.c` allocates it), so every call of today would allocate one
more object; with named keywords, the form `sub_request "/x", q1: "foo"`
of 3.4 would raise. The Ruby method keeps positional parameters,
`sub_request(location, query = nil, options = nil)`, and mruby passes a
call's `method: ...` as the last Hash. The rule of 3.4 tells the options
from a query.

### 5.7 `GET` without `method:`, also with a body

OpenResty and njs default to `GET` as well. Taking `POST` when a body is
given would make the method depend on another option; a call that sends
a body states its method.

## 6. What it leaves out

- Several subrequests at once: after v3.0.0, as item 20 of section 7 of
  the plan decided.
- Forwarding the client's body without a copy (OpenResty's
  `always_forward_body`): a call with options sends only the body it
  gives. It can be added later as an option.
- A detached subrequest (njs's `detached`), and the options `ctx`,
  `vars`, `copy_all_vars` and `share_all_vars` of OpenResty. Which
  variables a call starts with is fixed (4.5): OpenResty also gives a
  subrequest variables of its own unless an option asks for another way,
  and starts it with none; here it starts with what the operator decided,
  so that no option is needed to hand a value to the location. What the
  subrequest writes does not come back, because the response is the way
  back.
- Any change of the response: a streamed or truncated response, or a
  larger body than `subrequest_output_buffer_size`.
- Calls to a URL without a location: the upstream module is reached only
  through a location, so that its configuration (TLS, timeouts, keepalive)
  stays in nginx.
- v2: the v2 line takes no new features.

## 7. What the implementation found

Read in the sources of nginx 1.31.11 and 1.30.9 while implementing
section 4. `test/t/cases/sub_request_options.rb` checks the first three and
the size of the body. A wrong pointer of the fourth does not show in a
response: `ngx_mrb_unshare_headers_in` sets `headers.last` again before
every change that Ruby makes to the headers, so only another module that
calls `ngx_list_push` on the list would use it.

- `ngx_http_subrequest` also copies `discard_body`, which nginx sets when it
  reads and drops the client's body, for example for the `return` whose
  `error_page` runs the handler. The proxy module then sends
  `Content-Length: 0` before the body. Step 4 clears it.
- nginx sets `header_only` for a `HEAD` only on the main request
  (`ngx_http_header_filter`). Without it, a location that answers from nginx
  gives a body for a `HEAD`, and the `Content-Length` of a proxied answer to
  a `HEAD` counts against `subrequest_output_buffer_size`. Step 4 sets it,
  as the auth_request and mirror modules do on their subrequests.
- `headers_in_hash` of nginx 1.31.11 has an entry without a field of
  `ngx_http_headers_in_t`: `Proxy-Connection`, with the offset 0. Such a
  header goes only to the list.
- `headers.last` of the prepared list points into the struct of step 2, which
  step 4 copies, so step 4 moves the pointer to the copy.
- `client_max_body_size` of the location applies to `body:`, because nginx
  compares it with `content_length_n` in every location that a request
  enters: a larger body ends the subrequest with 413.
- `$request_method` is that of the main request, by nginx's own code, so
  the parameters of FastCGI, uwsgi and SCGI give the client's method.
- The design had the subrequest share the variables of the parent, as every
  subrequest of nginx does. Item 3 of section 8 and the reason of 5.1 do not
  hold then once the parent has used a variable of the headers, and the
  client's request changes. Section 4.5 has what was built, and items 11 to
  14 of section 8 test it.

## 8. Acceptance tests

A configuration and a case of their own (`test/conf/conf.d/` and
`test/t/cases/`), on ports free on `master` and on `next`. The service is
a second server of the test nginx that a location reaches with
`proxy_pass`, the path of the plan, whose mruby content handler answers
the method, the headers and the body that it received.

1. A `POST` with a body and two headers: the service gets the method, the
   body, `Content-Length` and both headers; the handler gets the service's
   status, headers and body.
2. `PUT`, `PATCH` and `DELETE` with and without a body; `POST` without a
   body sends `Content-Length: 0`; `GET` with headers only sends no
   `Content-Length`; `HEAD` gives the status and headers with an empty
   body.
3. The client sends `Authorization`, `Cookie` and a POST body: a call with
   options sends none of them, and `$http_cookie` of the subrequest is
   empty; a call without options sends the headers and no body.
4. A header given as an Array sends one field line for each value, and a
   `nil` value sends none.
5. The form of 3.4: `sub_request "/x", q1: "foo"` and
   `sub_request "/x", {q1: "foo"}` send the query `q1=foo`; a Hash that
   mixes `:method` with other keys raises `ArgumentError`.
6. Every error of 3.3 raises the named class before anything is posted
   (the service counts its requests in a shared dictionary, and the count
   does not change); a handler that rescues the error answers, and its
   request ends normally. The cases include a name and a value with CR LF,
   LF alone, NUL and DEL, a name with a space, `Content-Length` and
   `Transfer-Encoding` among the headers, the methods `get`, `CONNECT` and
   `FOO BAR`, and a body that is an Integer.
7. A body of 64 KB arrives intact.
8. With two servers in an upstream and `proxy_next_upstream error`, the
   first closing the connection, the second server gets the whole body.
9. Calls with options in a rewrite, an access and a content handler, and
   after `Nginx::Async.sleep`, resume the handler once each.
10. The existing cases of `sub_request` pass unchanged, and the suite
    passes under valgrind with every `ERROR SUMMARY` at 0 errors and under
    AddressSanitizer and UndefinedBehaviorSanitizer without a report.
11. The headers that a `proxy_set_header` of the server sends to the
    upstream of the client's request (`$proxy_add_x_forwarded_for`,
    `$http_cookie`, `$http_user_agent`) and its line in the access log are
    those of the same request without a call.
12. In the location of the service, `$http_cookie` and the others come from
    the call, also when the client's request used them before the call. A
    value that `set`, `mruby_variable` with Ruby, or a `map` that the
    request used gave a variable is there, and what the location writes
    does not come back. `$request_id` is that of the client's request, its
    upstream and its access log, whether something used it before the call
    or not.
13. Two calls of one handler to one location each send the `$http_host` of
    their own headers.
14. A call without options shares the variables in both directions.

## 9. Documentation and measurement in the implementing pull request

- `docs/class_and_method/README.md`: the section of
  `Nginx::Async::HTTP#sub_request` with the signature, the table of 3.2,
  the errors of 3.3, what a call with options carries and what a call
  without options inherits from the client, and the location directives
  that change the request (`proxy_method`, `proxy_set_header`,
  `proxy_pass_request_headers off` and `proxy_pass_request_body off` drop
  or replace what the call gives).
- A guide in English and in Japanese, "Call an HTTP API from a handler",
  with the introspection of a token (RFC 7662) as its sample: a `POST`
  with a form body and the gateway's credentials to a location that
  proxies to the authorization server, run by the suite. The guide
  [Authorize MCP tools per tenant](../../guides/mcp-tool-authorization.md)
  and its Japanese version point to it where they say that no test runs
  the POST.
- `docs/releases/v3.0.0.md` and `v3.0.0.ja.md`: an entry under "New
  features", and the entry of 3.4 under "Behavior changes: read before
  upgrading".
- `docs/HANDOFF.md`, the plan (step 9 and item 20) and the ledger of
  [edge-control.md](../edge-control.md) (`semantic-cache`,
  `ai-crawler-and-bot-control`), and this proposal moved to `archive/`.
- The comparison of `AGENTS.md`: the scenario `sub_request` shows the path
  of a call without options, and a new scenario `sub_request_post` (a
  `POST` of 2 KB with two headers to the backend of `test/soak/nginx.conf`)
  the path with options, added to the default set of `test/perf/perf.rb`.

## 10. Sources

Read on 2026-12-21:

- nginx 1.30.9 and 1.31.11 (`nginx_version` of `next`):
  `src/http/ngx_http_core_module.c` (`ngx_http_subrequest`),
  `src/http/ngx_http_request.h` (`ngx_http_headers_in_t`),
  `src/http/modules/ngx_http_proxy_module.c`
  (`ngx_http_proxy_create_request`), `src/http/ngx_http_upstream.c`
  (`ngx_http_upstream_init_request`, `ngx_http_upstream_reinit`,
  `ngx_http_upstream_send_response`),
  `src/http/ngx_http_postpone_filter_module.c`
  (`ngx_http_postpone_filter_in_memory`), `src/http/ngx_http_variables.c`.
  https://nginx.org/download/nginx-1.31.11.tar.gz
- OpenResty lua-nginx-module, `master` at `7dc54a352` (2026-12-20), newest
  tag `v0.10.32rc8`: `ngx.location.capture` in
  https://github.com/openresty/lua-nginx-module/blob/master/README.markdown,
  and `ngx_http_lua_adjust_subrequest` and
  `ngx_http_lua_copy_request_headers` in
  https://github.com/openresty/lua-nginx-module/blob/master/src/ngx_http_lua_subrequest.c,
  `ngx_http_lua_copy_escaped_header` in
  https://github.com/openresty/lua-nginx-module/blob/master/src/ngx_http_lua_util.c.
- njs, `master` at `831bc84d0` (2026-12-15), newest tag `1.0.3`:
  `r.subrequest()` in https://nginx.org/en/docs/njs/reference.html, and
  `ngx_http_js_ext_subrequest` in
  https://github.com/nginx/njs/blob/master/nginx/ngx_http_js_module.c.
- RFC 9110, sections 5.5 (field values), 5.6.2 (tokens), 8.6
  (`Content-Length`) and 9.1 (methods): https://www.rfc-editor.org/rfc/rfc9110
- RFC 7662, OAuth 2.0 Token Introspection, section 2.1:
  https://www.rfc-editor.org/rfc/rfc7662

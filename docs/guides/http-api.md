# Call an HTTP API from a handler

New in v3.0.0; you can try it in the pre-releases since v3.0.0-rc.5. Before
a request goes upstream, a gateway often asks another service: an
authorization server whether a token is active, a key service for a
credential, a ledger for the spending of a tenant, a guardrail whether a
prompt may pass. Such an API takes a method, headers and a body that the
gateway builds, not those of the client.

On v2, `Nginx::Async::HTTP.sub_request` takes a location and a query, and
sends the headers of the client's request to that location. On v3, it also
takes `method:`, `body:` and `headers:`. A call with one of these options
sends what it states, and no header and no body of the client. The handler
waits for the response without blocking the worker.

The call goes to a location of the same nginx, whose `proxy_pass` names the
service. TLS, the timeouts, the load balancing and the reuse of connections
stay in the configuration of nginx.

## The sample

The access handler of `/documents/` asks the introspection endpoint of an
authorization server ([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662))
about the Bearer token of each request: a `POST` of a form with the token,
and with the credentials of the gateway in `Authorization`. When the token
is active, names the API in `aud` and has the scope `documents`, the request
goes on to the API with the subject of the token in `X-Subject`, and without
the token.

```sample
label: development
case: test/t/cases/sub_request_options.rb
conf: test/conf/conf.d/113-guide-http-api.conf
script: test/html/guide_http_api.rb
script: test/html/guide_http_api_introspect.rb
request: test/html/guide_http_api.request
response: test/html/guide_http_api.response
```

In the test, stand-ins on 18278 answer for the authorization server and for
the API; no test runs a real authorization server. The case makes the token
and the credentials at run time, puts the token in place of `ACCESS_TOKEN`,
sends the request and compares the answer with the response above. It also
checks, on the same configuration:

- A request without a Bearer token gets 401 with
  `WWW-Authenticate: Bearer realm="documents"`, and a token that is not
  active, or whose `aud` does not name the API, the same with
  `error="invalid_token"`. A token without the scope gets 403 with
  `error="insufficient_scope"`.
- A token with `&`, `=` and `+` reaches the authorization server escaped, as
  one field of the form.
- When the authorization server refuses the credentials of the gateway, or
  answers something other than JSON, the client gets 503 and the request does
  not reach the API. An active token whose `sub` is missing, empty or not a
  string, or has a control character, gets the same.

## What to keep in mind

- Escape what goes into the body: `Nginx::Utils.encode_parameters` for a
  form, `JSON.generate` for JSON. A header value with a CR, an LF or another
  control character raises `ArgumentError`, before anything is sent.
- Check `status` before you read the body. A service that cannot be reached
  or does not answer in time gives 502 or 504 and an empty body, not an
  exception. Decide what the client gets then; the sample lets no request
  pass.
- Check for whom the token is, not only that it is active. An authorization
  server issues tokens for many services, and `active` alone lets a token of
  another one in. Leave the comparison of `aud` out only when the
  authorization server returns no `aud` and is configured to answer
  `"active": false` for a token that is not for your service
  ([RFC 7662, section 4](https://www.rfc-editor.org/rfc/rfc7662#section-4)).
- Check a value of the answer before a header of the next request carries it.
  `proxy_set_header` writes the value of a variable as it is, so a control
  character in `sub` could end the `X-Subject` line, and an empty `sub` would
  send the request to the API without a subject.
- Set the timeouts in the location of the service. The client waits for the
  answer of the service, and after it for the API.
- Raise `subrequest_output_buffer_size` for an answer larger than one memory
  page, as the sample does, and `client_max_body_size` for a body larger than
  1 MB. Both belong to the location of the service.
- Name the service with `https://`, and set `proxy_ssl_server_name on`,
  `proxy_ssl_verify on` and `proxy_ssl_trusted_certificate` in its location,
  so that the credentials go to that service only.
- Keep `proxy_ignore_headers X-Accel-Redirect;` in the location of the service.
  nginx follows this header of a response to another location of the same server,
  also to an `internal` one, and for a subrequest it runs no `allow`, no `deny`
  and no access handler there.
- In the location of the service, `$http_cookie` and the other variables of
  the headers come from the call, not from the client. So does `$host`: it is the
  `Host` of `headers:`, or the first name in `server_name` when the call has none.
  A variable that `set`,
  `map` or a script gave a value before the call keeps it there, unless a
  `set` of the `server` block, which nginx runs again for the call, replaces
  it. So check what a `proxy_set_header` in that location sends, one
  inherited from the `server` or `http` block included.
- `$request_id` is the same in the call as in the client's request, so
  `proxy_set_header X-Request-Id $request_id` lets the logs of the service
  be matched with those of the gateway.
  [The reference](../class_and_method/README.md#the-options-of-sub_request)
  has the details, the methods and the errors.
- The sample asks the authorization server once for each request. To ask
  less often, keep the answer for a few seconds in a
  [shared dictionary](../directives/README.md#mruby_shared_dict), under a
  digest of the token; a revoked token then passes until the entry expires.
- The credentials of the gateway are its secret. The sample reads them from
  a shared dictionary that the test fills; a deployment loads them once per
  worker, for example in `mruby_init_worker`, from a file that only nginx
  reads.

[Build a response from a subrequest](subrequest.md) has the simpler case, a
location whose answer the handler uses, and
[Authorize MCP tools per tenant](mcp-tool-authorization.md) a gateway that
decides by the tenant and the scopes of the token.

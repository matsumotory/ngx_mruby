# Verify access tokens in nginx

New in v3.0.0; you can try it in the pre-releases since v3.0.0-rc.5. Most
authorization servers issue access tokens as JWTs that they sign with a
private key. Whoever has the public key can check such a token without asking
the server.
[`Nginx::Signature::JWT`](../class_and_method/README.md#nginxsignaturejwt)
does that in an access handler, before nginx sends the request on, so that a
service behind nginx gets only requests with a good token.

## What v2 cannot do

No method of the default build of v2 verifies a signature that was made with
a private key: `Digest::HMAC` computes one with a shared secret, which the
gateway would have to hold as well. A configuration of v2 therefore asks
another service about each token, with `auth_request` or a subrequest, or
leaves the check to each service behind nginx.

## What v3 gives

- [`Nginx::Signature::Keys`](../class_and_method/README.md#nginxsignaturekeys)
  reads the public keys of the issuer from a file, a JWK Set or a key in
  PEM: RSA, ECDSA on P-256, P-384 and P-521, and Ed25519.
- [`Nginx::Signature::RemoteKeys`](../class_and_method/README.md#nginxsignatureremotekeys)
  fetches the JWK Set from the URL of the issuer, keeps it in a shared
  dictionary for all workers, and finds a new key of the issuer by itself.
- `Nginx::Signature::JWT.new` takes the keys and the rules: which algorithms
  are accepted, who issued the token (`issuer:`) and for whom (`audience:`).
  These three have no default, so a check that is left out is visible in the
  configuration.
- `verify` checks the signature, the rules and the times of the token, and
  returns its claims, a Hash. It raises an exception when one of them does
  not hold. A handler that does not rescue it ends the request with 500, so a
  mistake in the handler does not let a request through.

## The sample with the keys in a file

The server makes the rules in
[`mruby_server_context_handler_code`](../directives/README.md#mruby_server_context_handler_code),
which runs once when nginx reads its configuration;
[`mruby_init`](../directives/README.md#mruby_init-and-mruby_init_code) in the
`http` block does the same for all servers. When the file of the keys is
missing or has no key that can be used, nginx refuses the configuration.
Each worker gets its copy of the keys when it starts, and no request reads
or parses a key. All servers of the `http` block share the constants, so the
rules are in a Hash under the audience of the server. For another API, copy
the `server` block and write its name in `server_name` and in `api`: nginx
does not start while two servers have the same audience. `__NGXDOCROOT__` is
the directory into which `test.sh` writes the public key; write the directory
of your keys there.

```sample
label: development
case: test/t/cases/signature.rb
conf: test/conf/conf.d/113-guide-verify-tokens.conf
script: test/html/guide_verify_tokens.rb
request: test/html/guide_verify_tokens.request
response: test/html/guide_verify_tokens.response
```

The case makes a token when it runs, puts it in place of `ACCESS_TOKEN` and
compares the response. The token is of the user `user-1` and has the scope
`reports:read`. The case also checks that

- a request without a token gets 401 with `WWW-Authenticate: Bearer`, which
  tells the client to send one (RFC 6750);
- an expired token, a token for another audience, one that is no access token
  (`typ` is not `at+jwt`) and one with a changed signature get 401 with
  `error="invalid_token"`. The reason is in the error log only;
- a good token without the scope gets 403 with `error="insufficient_scope"`.

## The sample with the keys from the issuer's URL

Most issuers publish their JWK Set at a URL, which their metadata names as
`jwks_uri`. `RemoteKeys` takes the name of a location that fetches it and the
name of a shared dictionary, and takes the place of `Keys` in the rules.

```sample
label: development
case: test/t/cases/signature_remote_keys.rb
conf: test/conf/conf.d/116-guide-remote-keys.conf
script: test/html/guide_remote_keys.rb
request: test/html/guide_remote_keys.request
response: test/html/guide_remote_keys.response
```

nginx starts without asking the issuer, and the first request with a token
fetches the keys. When many requests come at once, one of them fetches and
up to 64 others wait for it (`max_waiting:`); the rest get 503 with
`Retry-After`. After that, the keys are in memory, and no request
waits until they are ten minutes old or a token names a key that is not among
them. The case checks, besides the response above and the refusals, that

- while the issuer has given no keys, a request with a token gets 503 with
  `Retry-After` and not 401: nothing is known about its token;
- a token signed with a key that the issuer has added is accepted, without a
  reload of nginx;
- a client that asks for `/_jwks` itself gets 404, because the location is
  `internal`.

## What to keep in mind

- **Write the audience of your service.** An authorization server issues
  tokens for many services. With `audience: :any`, your service accepts a
  token that a user gave to another one, which can then use it at yours.
- **Make a `Keys` and a `JWT` for each issuer.** `issuer:` takes an Array, but
  nothing ties a key to one of its names: with the keys of two issuers in one
  `JWT`, the first could sign a token that says it is from the second. An
  Array is for one issuer that uses more than one name. A handler that accepts
  two issuers asks the second `JWT` when the first raises
  `Nginx::Signature::Unverified`, which means that no key has the `kid` of the
  token. This tells the issuers apart only when each token has a `kid` and
  they do not use the same one. For `RemoteKeys`, each issuer has a location of
  its own as well, with its URL in `proxy_pass` and in `proxy_cache_key`. Where
  the URL has the name of an `upstream`, the location also needs the host of the
  issuer
  ([the reference](../class_and_method/README.md#nginxsignatureremotekeysverifyalgorithm-signature-data-kid--nil---true)
  says in which directives).
- **Name the key.** Most issuers write a `kid` into the token. `kid:` gives a
  key in PEM its id; a JWK Set has them. A token whose `kid` no key has is
  refused, and a key without an id is used only for tokens without a `kid`.
- **When the issuer changes its keys**, a file has to be replaced, and
  `nginx -s reload` reads it. Issuers publish the new key before they sign
  with it: a JWK Set with both keys accepts the tokens of both. `RemoteKeys`
  needs neither: a token with a `kid` that no key has makes it fetch the set,
  once in 30 seconds however many such tokens a client sends. When the issuer
  signs with a new key right after a fetch, its tokens get 401 for up to these
  30 seconds.
- **A key that the issuer withdraws** is accepted by `RemoteKeys` until it has
  fetched a new set with a key that can be used, for up to ten minutes and a
  day (`max_age:` and `stale:`). It fetches after ten minutes, or when a token
  names a key that it does not have. While the issuer cannot be reached, or
  answers with the status 200 and no key that can be used, the keys of before
  stay in use. A smaller `stale:` refuses tokens sooner, also when only the
  network to the issuer is down. To drop a key at once, restart nginx, and not
  earlier than 15 seconds after the issuer has changed its set, because the cache
  of `/_jwks` outlives a restart.
- **Keep the cache of `/_jwks`, and call `verify` first.** Over HTTP/2, a client
  can cancel the request that fetches the keys, and nginx then runs no more code
  of it. The cache has the response for the requests that come 5 to 10 seconds
  after such a fetch began, so a client that goes on canceling requests delays
  new keys by about 5 seconds. When no request comes in that time, when the
  location has no cache, or when the handler waits for something else before it
  calls `verify`, the client can keep new keys away for as long as it goes on,
  and a withdrawn key in use for up to ten minutes and a day.
- **HTTP/3 has no such protection.** A client that closes its HTTP/3 connection
  ends the fetch, and the cache gets no response. A client that goes on doing so
  can keep new keys away in the same way, until the keys are fetched for the
  request of another client. Where that is too long, do not accept HTTP/3 in this
  server, or give a smaller `stale:`.
- **Keep every directive of `/_jwks`**, also those with the default value. A
  location takes over what `http` and `server` set, such as
  `proxy_set_header Host $host`, with which the issuer is asked for a name of this
  server and not for its own. `X-Accel-Redirect` in `proxy_ignore_headers` keeps the
  response of the issuer from starting a request to another location of the
  server. [The reference](../class_and_method/README.md#nginxsignatureremotekeysverifyalgorithm-signature-data-kid--nil---true)
  says what each directive is for.
- **Verify the certificate of the issuer.** Whoever answers in its name
  chooses the keys, and `proxy_pass` does not check the certificate unless
  `proxy_ssl_verify on` is written.
- **A token stays good until it expires**, also after the issuer revoked it.
  Where a revoked token must be refused at once, ask the issuer about each
  token instead (introspection, RFC 7662):
  [Call an HTTP API from a handler](http-api.md) has that call.
- **Do not pass the token on** to a service that does not need it:
  `proxy_set_header Authorization "";`. To tell the service who the user is,
  set a header of your own from the claims, so that the client's header of
  the same name does not arrive.
- **Do not log the token or all claims.** Whoever reads the token in a log can
  use it until it expires. The `reason` of the exception has nothing of the
  token. An nginx built with `--with-debug` writes the request headers, the
  token included, at the level `debug`.
- The verification is computation, and the worker serves nothing else
  meanwhile. [The reference](../class_and_method/README.md#failures-of-nginxsignature)
  has the order of magnitude for each algorithm. `limit_req` bounds the
  requests of a client before the access handler runs.
- nginx refuses a request whose header line is longer than one buffer of
  `large_client_header_buffers`, 8 KB by default, and `verify` a token above
  `max_size:`, 8192 bytes by default. For longer tokens, raise both.

## What comes next

An MCP server or a gateway in front of one has more to check than the token:
[Authorize MCP tools per tenant](mcp-tool-authorization.md) verifies the
token in the same way and then decides about the tool and the tenant. Some
clients sign the request itself (HTTP Message Signatures, RFC 9421):
[Tell signed agents apart](signed-agents.md) verifies the signature of a crawler
or an agent.

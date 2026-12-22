# Verify access tokens in nginx

New in v3.0.0, on `next`; no pre-release has it yet. Most authorization
servers issue access tokens as JWTs that they sign with a private key.
Whoever has the public key can check such a token without asking the server.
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
- `Nginx::Signature::JWT.new` takes the keys and the rules: which algorithms
  are accepted, who issued the token (`issuer:`) and for whom (`audience:`).
  These three have no default, so a check that is left out is visible in the
  configuration.
- `verify` checks the signature, the rules and the times of the token, and
  returns its claims, a Hash. It raises an exception when one of them does
  not hold. A handler that does not rescue it ends the request with 500, so a
  mistake in the handler does not let a request through.

## The sample

The server makes the rules in
[`mruby_server_context_handler_code`](../directives/README.md#mruby_server_context_handler_code),
which runs once when nginx reads its configuration;
[`mruby_init`](../directives/README.md#mruby_init-and-mruby_init_code) in the
`http` block does the same for all servers. When the file of the keys is
missing or has no key that can be used, nginx refuses the configuration.
Each worker gets its copy of the keys when it starts, and no request reads
or parses a key. All servers of the `http` block share the constants, so
give each server's rules a name of their own. `__NGXDOCROOT__` is the
directory into which `test.sh` writes the public key; write the directory of
your keys there.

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
  they do not use the same one.
- **Name the key.** Most issuers write a `kid` into the token. `kid:` gives a
  key in PEM its id; a JWK Set has them. A token whose `kid` no key has is
  refused, and a key without an id is used only for tokens without a `kid`.
- **When the issuer changes its keys**, replace the file and run
  `nginx -s reload`. Issuers publish the new key before they sign with it: a
  JWK Set with both keys accepts the tokens of both. nginx does not fetch
  the keys from the issuer's URL in this version.
- **A token stays good until it expires**, also after the issuer revoked it.
  Where a revoked token must be refused at once, ask the issuer
  (introspection, RFC 7662), as before.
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

The keys of an issuer fetched from its URL, and the verification of requests
that an agent signs (HTTP Message Signatures, RFC 9421), are planned; [the
design](../proposals/signature-verification.md) says how. The MCP guide,
[Authorize MCP tools per tenant](mcp-tool-authorization.md), asks an
authorization server about each token; its sample does not use
`Nginx::Signature` yet.

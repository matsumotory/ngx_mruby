# Proposal: verify JWTs, Ed25519 signatures and HTTP Message Signatures in Ruby

Status: done. Decided on 2026-12-20 as the fourth of the four capabilities
of item 20 of section 7 of [the v3 plan](../v3-plan.md) (step 9(d) of
section 6 of the plan), and implemented in three pull requests to `next`:
`Nginx::Signature::Keys` and `Nginx::Signature::JWT`; then
`Nginx::Signature::RemoteKeys`; then `Nginx::Signature::HTTPMessage` and
`Nginx::Signature::WebBotAuth`, which moved this proposal here. The content is
now in [the reference](../../class_and_method/README.md#nginxsignature-module),
in the guides [Verify access tokens in nginx](../../guides/verify-tokens.md),
[Authorize MCP tools per tenant](../../guides/mcp-tool-authorization.md) and
[Tell signed agents apart](../../guides/signed-agents.md), and in the entries
of [the release notes of v3.0.0](../../releases/v3.0.0.md); the tests are in
`test/t/cases/signature.rb`, `signature_remote_keys.rb`,
`signature_http_message.rb` and `guide_signed_agents.rb` and in
`test/signature/`, and the performance comparison has the scenarios
`jwt_es256`, `jwt_ed25519` and `http_signature`. This document keeps the design
and its reasons. Section 10 says where the signed requests of the third pull
request differ from sections 3.4, 3.5 and 4.5.

## 1. What it is for

Two decisions of a gateway depend on a signature.

- Which user or program sent the request, and was its token issued for
  this gateway? The access tokens of most authorization servers are JWTs
  that the server signed. A gateway that has the public keys of the server
  can validate a token itself, without a call to another service for each
  request. The authorization specification of MCP asks more than the
  signature: a server validates that the token was issued for it as the
  audience.
- Which agent sent the request? A `User-Agent` proves nothing. Operators of
  crawlers and agents have started to sign their requests with HTTP Message
  Signatures (RFC 9421) in the profile that is called Web Bot Auth. A site
  that verifies the signature can give a known agent another rate, another
  representation or a refusal, and treats a request that only claims the
  name like any other.

Ed25519 is the algorithm of Web Bot Auth and one of the algorithms of a
JWT. A script can also use it directly, for example for a webhook whose
sender signs the body.

These serve the rows `mcp-tool-authorization` and
`ai-crawler-and-bot-control` of [edge-control.md](../edge-control.md).

## 2. What `next` has now

As of `next` at `82f7e2240`, before the first pull request (read on
2026-12-22):

- No bundled gem verifies a public-key signature in Ruby. The guide
  [Authorize MCP tools per tenant](../../guides/mcp-tool-authorization.md)
  validates the token with a subrequest to a location that stands in for
  the authorization server, on every request.
- `mrbgems/digest` computes hashes and HMAC with the EVP and `EVP_MAC`
  APIs of OpenSSL 3. It links `libcrypto`, does not compile with an older
  OpenSSL, LibreSSL or BoringSSL (`#error`), fetches its algorithms once
  when the gem is initialized, and is in the default build. So every
  default build of `next` has OpenSSL 3.0 or later, also when nginx is
  built without `--with-http_ssl_module`.
- `Nginx::SSL` chooses the certificate of a TLS handshake. It works only
  in the handshake handlers and has nothing to do with this proposal.
- `Nginx::Async::HTTP.sub_request` sends a GET to a location, with the
  headers of the client's request, the client's `Authorization` included,
  and gives the whole body of the response, up to
  `subrequest_output_buffer_size` of that location (one memory page by
  default). A larger response ends the client's request without an answer.
  Since part (b) of step 9, a call can have a method, headers and a body,
  and such a call carries no header of the client.
- `Nginx::SharedDict` keeps Strings and numbers with a time to live in
  shared memory, and `incr` adds to a counter atomically. It cannot be
  read or written while nginx reads the configuration.
- `Nginx::Request` gives `uri`, which nginx has decoded and normalized,
  `unparsed_uri`, the target as received, and `method`, all of which a
  script can assign, `scheme`, and `headers_in[name]`, a String, an Array
  for a field that came in several lines, or `nil`.
- `JSON.parse` of the default build (mattn/mruby-json) keeps the last of
  two members with the same name. The C reader behind
  `Nginx::Request#body_json` refuses them, but it reads a request body with
  the memory of a request and is not callable from a gem.
- There are no worker timers yet (step 7 of section 6 of the plan), so
  Ruby cannot fetch anything outside a request.

How others do it (sources in section 9):

| Implementation | Where the policy is written | Keys | Algorithms | `iss`, `aud` | A failure |
|---|---|---|---|---|---|
| nginx commercial `auth_jwt` | directives | a JWK Set from a file, or from a subrequest (`auth_jwt_key_request`) with `auth_jwt_key_cache`; reloads on an unknown `kid` when asked | no directive limits them | only when `auth_jwt_require` checks a variable | 401; 500 when a key cannot be loaded |
| Envoy `jwt_authn` | configuration | local or remote JWK Set, cached (10 minutes by default), fetched on demand or ahead | `allowed_algorithms`; empty means every algorithm that a key verifies | checked only when set | 401; 403 for another audience |
| lua-resty-jwt | Lua call, `verify_with` | given by the caller; loading once per worker is recommended; does not fetch | the list is required | checked only when given | a table with `verified` and `reason` |
| lua-resty-openidc | Lua call, `bearer_jwt_verify` | discovery and JWK Set in shared dictionaries (one day); fetched once more on an unknown `kid` | the expected list is an option | through claim checks that the caller passes | `nil` and an error text |
| Kong `jwt` | plugin configuration | one key per consumer in Kong's database | that of the consumer's key, HS256 by default | `iss` chooses the consumer; `aud` is not checked | 401 with a text |
| Kong `openid-connect` | plugin configuration | discovery, with at least 30 seconds between attempts | shared-secret algorithms are off by default | `issuers_allowed`, `audience_required`, both optional | 401, details only with `display_errors` |
| njs | JavaScript, WebCrypto `importKey` and `verify` | the script imports a JWK or SPKI key | the script names it for each call | the script's work | `verify` resolves to a boolean |

Three observations carry into section 5. In none of them is a missing check
of the audience an error of the configuration. A fetch for an unknown `kid`
needs a limit, as Kong has with its 30 seconds. And njs shows what a
general signature function leaves to the script: its examples for JWT decode
a token or create one with HS256, and none verifies one.

For Web Bot Auth, Cloudflare verifies at its edge and publishes libraries.
Its page accepts Ed25519 only, needs `tag="web-bot-auth"`, a `keyid` that
is the JWK thumbprint, `created` and `expires`, does not check the nonce,
and does not support the parameters `sf`, `bs`, `key`, `req` and `name` of
a component. It refuses the dictionary form of `Signature-Agent`, while
revision -01 of the draft requires signers to send that form and
allows verifiers to accept the older String form. Google's experimental
agent sends the dictionary form. A verifier that wants to recognize both
accepts both.

## 3. The API

Everything of this section is new, under `Nginx::Signature`.

| Class | Work | Where | State |
|---|---|---|---|
| `Nginx::Signature::Keys` | a set of public keys, parsed once; verifies one signature over bytes | HTTP and stream | on `next` |
| `Nginx::Signature::JWT` | the rules for a token | HTTP and stream | on `next` |
| `Nginx::Signature::RemoteKeys` | a JWK Set that a location serves, fetched again when it is old | HTTP | on `next` |
| `Nginx::Signature::HTTPMessage` | the rules for a request signed with RFC 9421 | HTTP | on `next` |
| `Nginx::Signature::WebBotAuth` | `HTTPMessage` with the rules of Web Bot Auth and a list of agents | HTTP | on `next` |

An object of these classes is made once, in `mruby_init` or
`mruby_init_worker`, and holds the rules and the parsed keys. A handler
only calls `verify`. One rule holds for every `verify`: it returns when
the signature and every rule hold, and raises otherwise.

### 3.1 A JWT

The sample takes the keys from `RemoteKeys`; `Keys.load` in its place reads
them from a file.

```nginx
http {
    mruby_shared_dict signature_keys 256k;
    proxy_cache_path /var/cache/nginx/signature_keys keys_zone=signature_keys_cache:1m;

    mruby_init_code '
        $tokens = Nginx::Signature::JWT.new(
          Nginx::Signature::RemoteKeys.new("/_jwks", "signature_keys"),
          algorithms: ["RS256", "ES256"],
          issuer: "https://auth.example.com",
          audience: "https://mcp.example.com/mcp",
          type: "at+jwt")
    ';

    server {
        listen 443 ssl;
        server_name mcp.example.com;
        ssl_certificate     /etc/nginx/tls/server.pem;
        ssl_certificate_key /etc/nginx/tls/server.key;

        # The public keys of the authorization server. Nothing of the client
        # is sent to it.
        location = /_jwks {
            internal;
            proxy_pass https://auth.example.com/jwks.json;
            proxy_set_header Host $proxy_host;
            proxy_ignore_client_abort on;
            proxy_ssl_server_name on;
            proxy_ssl_name $proxy_host;
            proxy_ssl_verify on;
            proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
            proxy_connect_timeout 2s;
            proxy_read_timeout 2s;
            proxy_next_upstream_timeout 3s;
            subrequest_output_buffer_size 64k;
            proxy_cache signature_keys_cache;
            proxy_cache_valid 200 10s;
            proxy_cache_key "$proxy_host$uri https://auth.example.com/jwks.json";
            proxy_cache_use_stale off;
            proxy_buffering on;
            aio off;
            proxy_ignore_headers X-Accel-Redirect X-Accel-Expires X-Accel-Buffering Cache-Control Expires Set-Cookie Vary;
        }

        location /mcp {
            mruby_access_handler /etc/nginx/ruby/verify_token.rb cache;
            proxy_set_header Authorization "";
            proxy_pass http://127.0.0.1:8080;
        }
    }
}
```

```ruby
# /etc/nginx/ruby/verify_token.rb
r = Nginx::Request.new
begin
  token = Nginx::Signature::JWT.bearer(r.headers_in["Authorization"])  # new
  r.store["claims"] = $tokens.verify(token)                            # new
rescue Nginx::Signature::Unavailable => e
  Nginx.log Nginx::LOG_ERR, "token not checked: #{e.reason}"
  Nginx.return Nginx::HTTP_SERVICE_UNAVAILABLE
rescue Nginx::Signature::Error => e
  Nginx.log Nginx::LOG_INFO, "token refused: #{e.reason}"
  Nginx::MCP.unauthorized "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
end
```

`JWT.new(keys, algorithms:, issuer:, audience:, ...)`:

| Argument | Type | When omitted | What it does |
|---|---|---|---|
| `keys` | `Keys` or `RemoteKeys` | required | Where the key comes from. |
| `algorithms:` | Array of Strings | `ArgumentError` | The values of `alg` that are accepted, compared byte for byte: `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`, `Ed25519`, `EdDSA`. Any other name raises `ArgumentError`, `none` and `HS256` included. |
| `issuer:` | String, Array of Strings or `:any` | `ArgumentError` | `iss` must be one of them. An Array is for one issuer with several names: nothing ties a key to one of them (4.3). |
| `audience:` | String, Array of Strings or `:any` | `ArgumentError` | `aud`, a String or an Array, must hold one of them. |
| `type:` | String | not checked | `typ`, compared without case and without the prefix `application/`. `"at+jwt"` for the access tokens of RFC 9068. |
| `leeway:` | Integer, seconds | 60 | The difference of clocks that `exp`, `nbf` and `iat` allow. |
| `max_size:` | Integer, bytes | 8192 | A longer token is refused before anything is decoded. |

- `verify(token)` returns the claims, a Hash with String keys.
- `JWT.bearer(value)` returns the token of an `Authorization` value with
  the scheme `Bearer`, without regard to its case, or `nil`. `verify(nil)`
  raises with the reason `:missing`.
- A token without `exp` is refused as `:malformed`, like one whose `exp`,
  `nbf` or `iat` is not a number. `nbf` and `iat` are checked when they are
  there; a token whose `iat` is in the future is refused.
- `EdDSA` is accepted only with an Ed25519 key. RFC 9864 gives this
  algorithm the name `Ed25519` and deprecates `EdDSA`; issuers use both
  names, so the list states each one that is accepted.

### 3.2 Keys

```ruby
# In mruby_init: read when nginx starts or reloads its configuration.
$a = Nginx::Signature::Keys.load("/etc/nginx/keys/issuer.jwks")
$b = Nginx::Signature::Keys.load("/etc/nginx/keys/issuer.pem", kid: "main")
$c = Nginx::Signature::Keys.new(text)         # the same formats in a String
```

- The formats are a JWK Set or one JWK in JSON (RFC 7517), and one public
  key in PEM (`SubjectPublicKeyInfo`, the only block of the text). `kid:` is
  for a key in PEM; with a JWK, which has its own, it raises
  `ArgumentError`. `load` reads a file and blocks
  while it does, so it belongs in `mruby_init` or `mruby_init_worker`, not
  in a handler. A reload of nginx reads the file again.
- Accepted keys: RSA from 2048 to 8192 bits, EC on P-256, P-384 and P-521,
  and Ed25519.
- A key of a JWK Set that cannot verify a signature here is left out, as
  RFC 7517 asks: an unknown `kty` or curve, `use` other than `sig`,
  `key_ops` without `verify`, an `alg` that is not one of the key's type, an
  RSA key of another size, a point that is not on its curve, an Ed25519 key
  of small order or in another encoding (4.2), a symmetric key
  (`oct`), and a key with its private part (`d`), which must not be
  published. `ArgumentError` when no key remains, when the text is not
  one of the formats, when an object has the same name twice, or when it
  is longer than 64 KB or has more than 64 keys. The message names no
  part of the text.
- `x5c`, `x5t`, `x5u` and `jku` are not read.
- `keys.kids` gives the ids, `keys.size` the number.

`RemoteKeys.new(location, dict, max_age: 600, retry_after: 30,
stale: 86400, wait: 2000, max_waiting: 64)`:

| Argument | What it does |
|---|---|
| `location` | An `internal` location of the server, which names the URL with `proxy_pass`. The set is stored under this name, so two sets in one dictionary need two names, also in two servers. |
| `dict` | The name of an `mruby_shared_dict`. |
| `max_age:` | Seconds after which the set is fetched again. |
| `retry_after:` | The time after a fetch, good or not, in which there is no other (4.4). |
| `stale:` | Seconds after `max_age` for which the set stays in use while no new one can be fetched. |
| `wait:` | Milliseconds that a request that has no key for its token waits while another request fetches the set. |
| `max_waiting:` | How many requests wait for one fetch. The next ones go on at once with what is there. |

`RemoteKeys#verify(algorithm, signature, data, kid = nil)` is that of `Keys`
(3.3), and is what `JWT` calls.

### 3.3 An Ed25519 signature over bytes

```ruby
# A webhook whose sender signs "timestamp.body" with Ed25519 and sends the
# signature in base64 with its padding (=). The location has
# mruby_enable_read_request_body on, and client_body_buffer_size is at least
# the largest body that the sender may send.
r = Nginx::Request.new
body = r.body
time = r.headers_in["X-Example-Timestamp"].to_s
signature = r.headers_in["X-Example-Signature"].to_s.unpack("m")[0]
# Digits only: the signature covers the joined text and does not say where the
# time ends, so a part of the body could be moved into the time. And at most
# five minutes from now, so that a copy of the request is refused after that.
# The body is nil when nginx wrote it to a temporary file, because it is larger
# than client_body_buffer_size: without the check, "#{body}" would be empty and
# the signature of an empty body would do for it.
unless body && time =~ /\A[0-9]+\z/ && (Time.now.to_i - time.to_i).abs <= 300
  Nginx.return Nginx::HTTP_UNAUTHORIZED
  return
end
begin
  $hook_keys.verify "Ed25519", signature, "#{time}.#{body}"          # new
rescue Nginx::Signature::Error
  Nginx.return Nginx::HTTP_UNAUTHORIZED
end
```

`Keys#verify(algorithm, signature, data, kid = nil)` returns `true` or
raises. The script names the algorithm; the names are those of
`algorithms:` in 3.1. The signature is the bytes of the JWS form (64 bytes
for Ed25519; `r` and `s` one after the other for ECDSA). A script that uses
this method checks the time and everything else itself. Where the signed text
joins several parts, as here, it also checks the form of the parts: a request
whose time is `1700000000` and whose body is `v=1.5&id=7` has the signed text
of one whose time is `1700000000.v=1` and whose body is `5&id=7`, and
`to_i` gives the same number for both times. And it refuses a body that is
`nil`, which `Nginx::Request#body` returns for one that nginx wrote to a
temporary file: joined to the text, `nil` is an empty body.

### 3.4 A signed request

```ruby
# In mruby_init: partners sign their requests to this API.
$partners = Nginx::Signature::HTTPMessage.new(
  Nginx::Signature::Keys.load("/etc/nginx/keys/partners.jwks"),
  algorithms: ["ed25519"],
  authority: "api.example.com",
  components: ["@method", "@target-uri", "content-digest"],
  tag: "example-partner-api",
  max_age: 300)

# In an access handler; the location reads the body because the policy
# lists content-digest.
s = $partners.verify(Nginx::Request.new)                               # new
s.keyid; s.nonce; s.created; s.components
```

| Argument | When omitted | What it does |
|---|---|---|
| `algorithms:` | `ArgumentError` | `ed25519`, `ecdsa-p256-sha256`, `ecdsa-p384-sha384`, `rsa-pss-sha512`, `rsa-v1_5-sha256`, the names of the registry of RFC 9421. |
| `authority:` | `ArgumentError` | The names under which this server is reached, a String or an Array (`"api.example.com"`, `"api.example.com:8443"`), or `:any`. The signature must cover `@authority` or `@target-uri`, and the authority of the request must be one of the list. |
| `components:` | `ArgumentError` | What the signature must cover at least. `@target-uri` covers `@scheme`, `@authority`, `@path` and `@query` as well. `"content-digest"` also makes `verify` compare the digest with the body. |
| `tag:` | `ArgumentError` | The `tag` that chooses the signature. |
| `max_age:` | `ArgumentError` | Seconds after `created` for which a signature is accepted; `created` is required. An earlier `expires` ends it earlier. |
| `leeway:` | 10 | The difference of clocks, in seconds. |
| `scheme:` | the scheme of the connection | `"https"` when TLS ends in front of this nginx. |

`verify(request)` returns an `Nginx::Signature::Verified` with `label`,
`keyid`, `algorithm`, `created`, `expires`, `nonce`, `tag`, `components`
(only what the signature covers) and `agent` (3.5). A signature can be sent
twice within its time; a script that must refuse the second one keeps the
nonce, after `verify`, so that only signed requests fill the dictionary:

```ruby
key = "#{s.keyid} #{s.nonce}"
first = s.nonce && Nginx::SharedDict["nonces"].incr(key, 1, 600) == 1
Nginx.return Nginx::HTTP_FORBIDDEN unless first
```

The time to live is at least `max_age` plus twice `leeway`, and the
dictionary is declared without `evict`: when it is full, `incr` raises and
the request is refused.

### 3.5 Web Bot Auth

```nginx
mruby_shared_dict signature_keys 256k;
mruby_variable $agent "";

mruby_init_code '
    $agents = Nginx::Signature::WebBotAuth.new(
      { "https://agent.example" => Nginx::Signature::RemoteKeys.new(
          "/_agents/example", "signature_keys") },
      authority: "www.example.com")
';

map $agent $unsigned_client {
    default "";
    ""      $binary_remote_addr;
}
limit_req_zone $unsigned_client zone=unsigned:1m rate=2r/s;
limit_req_zone $agent           zone=agents:1m   rate=20r/s;

server {
    listen 443 ssl;
    server_name www.example.com;
    ssl_certificate     /etc/nginx/tls/server.pem;
    ssl_certificate_key /etc/nginx/tls/server.key;

    location = /_agents/example {
        internal;
        proxy_pass https://agent.example/.well-known/http-message-signatures-directory;
        proxy_ignore_client_abort on;
        proxy_ssl_server_name on;
        proxy_ssl_verify on;
        proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
        proxy_connect_timeout 2s;
        proxy_read_timeout 2s;
        subrequest_output_buffer_size 64k;
    }

    location /search {
        mruby_rewrite_handler /etc/nginx/ruby/identify_agent.rb cache;
        limit_req zone=unsigned burst=5;
        limit_req zone=agents burst=20;
        proxy_pass http://127.0.0.1:8080;
    }
}
```

```ruby
# /etc/nginx/ruby/identify_agent.rb
r = Nginx::Request.new
if r.headers_in["Signature-Input"]
  begin
    Nginx::Var.new.set "agent", $agents.verify(r).agent                # new
  rescue Nginx::Signature::Invalid => e
    Nginx.log Nginx::LOG_INFO, "agent signature refused: #{e.reason}"
    Nginx.return Nginx::HTTP_FORBIDDEN unless e.reason == :missing
  rescue Nginx::Signature::Error
    # not verified: an agent or key that is not known, or no keys now.
    # The request goes on as one without a signature.
  end
end
```

`WebBotAuth.new(agents, authority:, ...)` takes a Hash from the URL in
`Signature-Agent` to the keys of that agent, a `Keys` or a `RemoteKeys`,
and the arguments of `HTTPMessage` with these defaults: `tag:
"web-bot-auth"` (fixed), `algorithms: ["ed25519"]`, `components:
["@authority"]`, `max_age: 86400`, the longest that the draft recommends.
In addition to `HTTPMessage`:

- `expires` and `keyid` are required, and `keyid` is compared with the JWK
  thumbprint (RFC 7638) that is computed from the key itself.
- The signature must cover the member of `Signature-Agent` with its own
  label. The older form, one String, is accepted when the whole field is
  covered.
- The key is looked up only among the keys of the agent that the signature
  covers, so an agent cannot sign in the name of another one.
- A key of the set is not used outside its `nbf` and `exp`, and the test
  keys that RFC 9421 publishes are refused.

### 3.6 Failures

```
Nginx::Signature::Error < StandardError   #reason, a Symbol
  Nginx::Signature::Invalid               the token or signature is refused
  Nginx::Signature::Unverified            what is known here cannot judge it
  Nginx::Signature::Unavailable           there are no keys
```

| Class | `reason` |
|---|---|
| `Invalid` | `:missing`, `:malformed`, `:too_large`, `:encrypted`, `:algorithm`, `:critical`, `:type`, `:key` (the key is not for this algorithm, or more than one key fits), `:signature`, `:expired`, `:not_yet_valid`, `:issuer`, `:audience`, `:coverage`, `:authority`, `:digest` |
| `Unverified` | `:unknown_key`, `:unknown_agent`, `:unsupported` (a component or parameter that section 6 leaves out) |
| `Unavailable` | `:no_keys` |

The reasons from `:coverage` to `:digest`, `:unknown_agent` and
`:unsupported` are for signed requests. Only `RemoteKeys` raises
`Unavailable`.

The three classes are the three outcomes that a policy treats differently.
The draft of Web Bot Auth asks for the same distinction: a request that
could not be verified is not evidence against the agent. For a token, all
of them mean no access: 401, and 503 for `Unavailable`.

The message of the exception is the reason in words. It never has a part
of the token, the signature, a header, a claim, the `kid` that the client
sent, or the text of an OpenSSL error. A script may log the reason, the
agent and the ids of its own keys; it does not log the token, the claims
or the nonce, and does not send the reason to the client, which needs only
`invalid_token` (RFC 6750).

An exception that no code rescues ends the request with 500, so a script
that forgets the `rescue` refuses the request.

## 4. How it is carried out

### 4.1 Where the code is

A gem `mrbgems/signature`, in the default build, with C and Ruby, and one
C function in the HTTP module:

| Part | Language | Reason |
|---|---|---|
| `Keys`: PEM and JWK to `EVP_PKEY`, thumbprints, verification | C | OpenSSL |
| Strict base64url, the check of the JSON text, the members of a token's header (4.3) | C | every byte of an untrusted input |
| Parser and serializer of Structured Fields (4.5) | C | the same |
| The rules for claims, components, times and the choice of a signature | Ruby | few steps for each request, and the part that a reader audits |
| `RemoteKeys` | Ruby | `sub_request` and `Nginx::SharedDict` are Ruby methods |
| The request as received (4.5) | C, in `src/http/ngx_http_mruby_request.c` | nginx's structures |

A gem and not the HTTP module, because `Keys` and `JWT` need no request:
they then work in `stream {}` as well, and in a build without
`--with-http_ssl_module`. The gem needs no header of nginx; it uses
`JSON.parse` of mattn/mruby-json, as `mrbgems/mcp` does. `RemoteKeys`,
`HTTPMessage` and `WebBotAuth` raise `RuntimeError` in the stream module.

### 4.2 Keys and OpenSSL

- The gem follows `mrbgems/digest`: `OPENSSL_API_COMPAT` 30000, `#error`
  below OpenSSL 3, digests that are fetched once, and `ERR_clear_error()`
  after a failure, so that nginx does not log a stale error for a TLS
  connection. The digests are fetched when a `Keys` is made and belong to
  it, so a configuration without `Nginx::Signature` fetches none.
- A JWK becomes an `EVP_PKEY` with `EVP_PKEY_fromdata`: `n` and `e` for
  RSA; the group name and the uncompressed point for EC; the 32 bytes for
  Ed25519. `EVP_PKEY_public_check` then validates it, which includes that
  a point of an EC key is on its curve (RFC 8725, section 3.4). The size of
  an RSA key and of `e` is checked before, as the check of a very large key
  takes long.
- For Ed25519, `EVP_PKEY_public_check` looks only at the length of the key
  (the default provider of OpenSSL 3.0.2, 3.5.9 and 4.1.1), and the
  verification takes a point of small order and a `y` of p = 2^255 - 19 or
  more. With such a point anyone can sign: with the identity as the key, the
  signature of R = the identity and S = 0 is good for every text. So the gem
  checks the key itself when it reads it, with the numbers (`BIGNUM`) of
  OpenSSL: `y` is below p, a point of the curve has it, and it is not one of
  the five values of `y` of the points whose order divides 8. These are the
  values of `ge25519_has_small_order` in libsodium, and the suite computes
  them again from the curve.
- The keys are in a C object that the Ruby object holds. nginx creates the
  `mrb_state` while it reads the configuration, and each worker gets its
  copy by `fork`, so keys that `mruby_init` loads are parsed once, not in
  each worker and not in a request.
- A verification uses `EVP_DigestVerifyInit` and the one-shot
  `EVP_DigestVerify`, the form that Ed25519 needs, with one `EVP_MD_CTX`
  that each `Keys` keeps and resets. RSA-PSS uses the hash of
  the algorithm for MGF1 and a salt of the length of the hash, as RFC 7518
  and RFC 9421 fix it. A signature must have exactly the length that RFC
  7518 fixes: that of the modulus for RSA, where OpenSSL alone would also
  take an RSA-PSS signature without its leading zeros, and 64, 96 or 132
  bytes for ECDSA; `ECDSA_SIG` turns the latter into the DER form that
  OpenSSL takes.
- No function used is deprecated in OpenSSL 3.0 to 4.x, and none is newer
  than 3.0. The cells of CI with OpenSSL 3.5 and 4.1 build it.
- LibreSSL and BoringSSL: the default build already needs OpenSSL 3
  because of `mrbgems/digest`; this gem adds no new limit.
- FIPS: the algorithms come from the providers that the configuration of
  OpenSSL activates. The source of the FIPS provider lists ECDSA and
  Ed25519 in 3.0.0, 3.4.0 and 3.5.0, and its documentation RSA, ECDSA and
  Ed25519 in 4.1.1. Which of them a validated module approves is in its
  certificate, which this proposal did not check. `JWT.new` and
  `HTTPMessage.new` raise `NotImplementedError` for an algorithm that the
  process does not provide, so that nginx does not start with a policy
  that can never accept a request.

### 4.3 The steps for a JWT

1. The length, then the form: three parts joined by two dots, the first two
   not empty. An empty signature goes on to steps 4 and 6, so that `alg:
   none` is refused as `:algorithm`. Five parts are an encrypted token (JWE) and give `:encrypted`. The JSON
   serialization of JWS is `:malformed`.
2. base64url as RFC 7515 defines it: no padding, no whitespace, no other
   character, no length that cannot occur, and no set bits after the last
   byte, so that one token has one spelling. Each part is decoded when its
   step needs it: the header in step 3, the signature before the key is chosen
   in step 5, and the payload in step 7.
3. The header: a C function walks the JSON text once. It refuses text that
   is not valid UTF-8 or JSON, a name that occurs twice in one object or
   holds U+0000, half of a surrogate pair, and more than 32 levels. It also
   returns `alg`, `kid`, `typ` and whether `crit` is there. The header is
   read before the signature is verified, and the time of `JSON.parse` of
   mattn/mruby-json grows with the square of the number of names, so no Hash
   is made of it. RFC 7515 and RFC
   7519 allow a parser to keep the last of two equal names or to refuse
   them; refusing means that the gateway and a service behind it cannot
   read two different values from one token.
4. `alg` must be in the list. A `crit` of any content gives `:critical`,
   because this verifier implements no extension. `jku`, `jwk`, `x5u` and
   `x5c` are never used as a source of a key (RFC 8725, section 3.10). A
   `kid` that is not a String is `:malformed`. The `typ` of `type:` comes
   last.
5. The key: with a `kid`, the keys with that id; without, all keys. Those
   whose type, curve, `alg`, `use` and `key_ops` do not fit the algorithm
   drop out. Exactly one must remain. The verifier never tries several
   keys. No key with the `kid` gives `Unverified` with `:unknown_key`;
   a key that does not fit, and more than one that does, give `:key`. A key
   without an id verifies only a token without a `kid`. `EdDSA` and
   `Ed25519` are one algorithm when a JWK names it.
6. The signature, over the bytes as received.
7. The payload, checked as in step 3; it must be an object, and `JSON.parse`
   makes the Hash. The claims are read only after the signature is good.
8. `exp`, `nbf` and `iat` must be finite numbers; `iss`, `aud` as in 3.1,
   compared byte for byte.

The pitfalls of RFC 8725 and of its successor draft, and what stops each:

| Pitfall | What stops it |
|---|---|
| `alg: none`, in any case | No such algorithm exists in the gem; the list is compared byte for byte. |
| A public key used as an HMAC secret | The gem has no HMAC algorithm, and a key object has only public keys. |
| The algorithm does not fit the key | Step 5. |
| An algorithm that nobody meant to allow | The list has no default. |
| `crit`, `b64: false`, other extensions | Step 4. |
| A `kid` as a path, a query or a trigger for fetches | `kid` is only compared with ids in memory; 4.4 limits the fetches. |
| Clocks | `leeway`, 60 seconds; a token without `exp` is refused. |
| A forgotten `iss` or `aud` | Both have no default; `:any` is visible in the configuration. |
| An issuer that signs for another one (RFC 8725, section 3.8) | One `Keys` and one `JWT` for each issuer. The reference and the guide say it, because `JWT` cannot see whose keys it has. |
| An ID token or another JWT used as an access token | `audience:`, and `type: "at+jwt"` where the issuer follows RFC 9068. |
| JWE and nested tokens | Step 1; a nested token's payload is not a JSON object. |
| Very large input, deep nesting, many names | `max_size`, 32 levels, limits of a JWK Set, step 3. |
| Padding, whitespace, duplicate names | Steps 2 and 3. |

### 4.4 A JWK Set from a URL

The dictionary holds three entries for each location: the text of the set,
the time at which its fetch began, and the entry of the fetch. The time is the
version of the set as well. Each worker holds the parsed keys with their time.

1. `verify` reads the time from the dictionary. When it differs from that
   of the worker, the worker reads the text, and parses it once unless it is
   the text that it has.
2. When there is no set, when the set is older than `max_age`, or when the
   `kid` is not in it, the request adds 1 to the entry of the fetch
   (`incr`, which gives a new entry 5 seconds to live), once. The one request
   of all workers that gets 1 fetches. When it has ended, with or without a new
   set, it sets the entry to a number far below 0 for `retry_after`. A
   request that gets such a number does not fetch, and one that gets more
   than 1 knows that another request is fetching now.
3. The request that fetches waits in `sub_request`, as any subrequest:
   the worker serves others meanwhile. The call sets its own headers
   (part (b) of step 9), so nothing of the client reaches the key server.
4. Only status 200 with a body that `Keys.new` accepts replaces the set.
   Every other outcome keeps the old one, up to `stale`, and logs an
   error with the name of the location and the reason. So a key that the
   issuer has withdrawn is accepted until a new set with a key that can be
   used has been fetched, for `max_age` and `stale` at most: an answer 200
   with no keys, or with keys of unsupported types only, does not remove it,
   because a broken answer of the issuer would otherwise refuse every token.
   A restart of nginx drops the keys. A fetch that lasts longer than 5 seconds
   can end after a later one: its response is not used when the dictionary has
   a set whose fetch began later, and the entry of the fetch stays as the later
   one has left it.
5. While another request fetches, a request that has a key for its token,
   from a set older than `max_age`, goes on with it. One that has none,
   because there is no set or none of its keys has the `kid`, waits in
   `Nginx::Async.sleep`, up to `wait`, for the new set. It only reads the entry
   of the fetch, and goes on when the fetch has ended or the entry has expired;
   it never fetches itself. Without a set after that, it raises `Unavailable`.
   When `max_waiting` requests have waited for this fetch, the next one does not
   wait.

An unknown `kid` therefore costs one fetch per `retry_after` for all workers,
whatever a client sends as `kid`, and no verification.

**A fetch that does not end.** The last step of 2 is missing when no Ruby code
of the request runs after the fetch:

- The response is above `subrequest_output_buffer_size` (section 2). The
  samples set it to 64k, the limit of `Keys`.
- The client of an HTTP/1.1 request closed its connection, and the location does
  not have `proxy_ignore_client_abort on`, which the samples have.
- The client canceled an HTTP/2 request, or closed its HTTP/2 connection. nginx
  1.31.11 receives the response of the subrequest and then ends the request, also
  with `proxy_ignore_client_abort on`.
- The client closed its HTTP/3 connection. nginx 1.31.11 ends the request at
  once, and the subrequest with it, before the response has arrived.

The entry of the fetch then ends by itself after its 5 seconds. A client can
cancel requests on purpose, so three things keep it from holding a new set back
over HTTP/2:

- The location has a cache of 10 seconds. The response of the canceled fetch is
  in it, so the first request that comes 5 to 10 seconds after that fetch began
  gets it without a wait for the network, in the same event of nginx. A cancel
  that follows this request comes after its fetch has ended.
- A request that waits does not fetch (step 5). A canceled request goes on after
  `Nginx::Async.sleep`, but nginx ends it after a subrequest, also after one that
  the cache answers.
- The timeouts of the location are below the 5 seconds.

The location of the samples also has the directives that keep its cache working
with the default value, because it takes over those of `http` and `server`:
`proxy_buffering off`, `aio threads` or a `proxy_cache_key` with `$request_uri`
there, and `X-Accel-Buffering: no` from the issuer, each kept the first set away
for the whole 20 seconds of a run with canceled requests. An inherited
`proxy_cache_use_stale` makes an old response count as a new set.

Without the cache, a client that sent about 20 or 70 requests per second and
canceled them kept a withdrawn key in use, and the first set away, for the whole
40 seconds of each run, although another client asked for the set all the time.
With the cache and waiting requests that can fetch, a new set took 20 and 40
seconds in two runs with canceled requests only. With the cache and waiting
requests that do not fetch, it was there after 4.9 to 5.2 seconds in 12 runs,
for a withdrawn key and for the first set, with about 20 to 130 canceled
requests per second and one request to the issuer. What is left:

- For these 5 seconds, a withdrawn key stays in use, and without a set `verify`
  raises `Unavailable`.
- When no request comes in the second 5 seconds, the next fetch goes to the
  issuer and can be canceled again. When a client sends the only requests, it
  can thus go on using a withdrawn key for up to about half of the time, until
  the set is `max_age` and `stale` old.
- A handler that waits before it calls `verify` calls it for canceled requests as
  well, and the cache does not help. The reference says to call `verify` first.
- Over HTTP/3, the cache does not help either. With about 100 connections per
  second that a client closed during its request, and another client that sent 1
  or 10 requests per second, a new set took 15 and 25 seconds for a withdrawn
  key; the first set took 30 seconds in one run and was not there after 30
  seconds in another. The new set arrives when the request that fetches is one of
  the other client. A fetch that no client's request holds would end this; it
  needs a subrequest without a request of a client, for example from a timer,
  which ngx_mruby does not have. The reference and the guide name what is left and
  what an operator can do.

The requests with an unknown `kid` wait for a fetch that has started, instead
of being refused at once, because a new key of the issuer arrives this way:
when it starts to sign with the key, many requests bring the new `kid` at the
same time, and all but the one that fetches would get 401 for a good token.

In a handler that cannot wait for a subrequest (`mruby_set`, log handlers,
filters, the handler of the TLS handshake, and a block that a method in C
calls), `RemoteKeys` uses the keys that are there and raises `Unavailable`
when there are none. It takes its entry of the fetch away again, so that the
next request can fetch.

The URL is in the configuration, so a client cannot choose where nginx
connects. nginx does not follow redirects for `proxy_pass`, verifies the host,
and bounds the time. It resolves the name only when it reads its configuration,
unless the location names an `upstream` whose `server` has `resolve`.

### 4.5 A signed request

**The fields.** `Signature-Input`, `Signature`, `Signature-Agent` and
`Content-Digest` are Dictionaries of Structured Fields (RFC 9651). Several
lines of a field are joined with a comma and a space before parsing. The
parser follows the algorithm of the RFC, with limits: 8 KB for a field,
32 components, and 16 parameters. The last line of the signature base,
`@signature-params`, is the parsed inner list serialized again, with the
parameters in the order received, as RFC 9421 defines it; copying the text
would fail for a signer that writes it with other spaces.

**The values.** The signature is over the request as the client sent it,
so the derived components come from what nginx received and not from what
it made of it:

| Component | Source | What must not be used |
|---|---|---|
| `@method` | `method_name` of the request, in the case received | |
| `@path` | the received target up to `?`; `/` when empty | `$uri`: decoded, slashes merged, changed by a rewrite |
| `@query` | the received target from `?`; `?` alone when there is none | `$args`: a script or a rewrite can change it |
| `@request-target` | the received target | |
| `@authority` | the authority of the request line or of `:authority`, else `Host`; lower case, without the default port of the scheme | `$host`: no port, and the server's name when the request has none |
| `@scheme` | `https` or `http` of the connection, or `scheme:` | |
| `@target-uri` | the three above | |

A new C function returns these. The target and the authority come from the
fields that nginx's parser sets and that no directive or Ruby method
changes (`uri_start`, `uri_end`, `host_start`, `host_end`). It uses the
main request; `verify` in a subrequest raises `RuntimeError`.

A header field is the value of `headers_in`, whitespace removed at both
ends (nginx removes spaces, not tabs), several lines joined with a comma
and a space. nginx refuses a folded line. A field that nginx dropped
(`ignore_invalid_headers`) is missing, and then the signature is refused.
A script that changes request headers or the method (`headers_in[]=`,
`method=`) does so after `verify`. An `error_page` redirect changes the
method to `GET` as well, so the reference says to verify in the rewrite or
access phase.

**The choice of the signature.** A request can carry several. Those whose
`tag` is the configured one are candidates; the label has no meaning (RFC
9421, section 7.2.5). At most two are verified, each with its own key and
its own components, and the first good one is returned, so that a second
signature that is bad does not refuse a good one. When none is good, the
error of the first candidate is raised.

**The rules, before the public-key operation.** The time, the components,
the authority, the algorithm. When the signature has the parameter `alg`,
it must be the algorithm of the key. An identifier that occurs twice in
the list is `:malformed`. A component that the request does not have, or a
parameter `req`, is `:coverage`.

**Why `authority:` is required.** A signature that covers only
`@authority` is good for any request to that authority until it expires.
An agent visits many sites, and each of them sees a good signature for its
own name. If such a site sends the request on to this server with its own
name in `Host`, nginx serves it from the default server of the port, and
the signature, checked against the `Host` of the request, is correct. The
server has to compare the authority with its own names. This is the
`aud` of a signed request.

**The body.** RFC 9421 signs `Content-Digest`, not the body, and points
out that a verifier must compare that value with the body itself. When
`components:` lists `content-digest`, `verify` computes `sha-256` or
`sha-512` of the body and raises `:digest` when none of the two is there
or one differs. The location needs `mruby_enable_read_request_body on`;
without it `verify` raises `RuntimeError`. When the signature covers
`content-digest` without the policy asking for it, the value is only a
header, and the reference says so.

### 4.6 The time that a verification takes

A verification is computation. The worker does nothing else meanwhile, as
for the public-key operations of a TLS handshake. Published results of
`openssl speed`, one core:

| Algorithm | OpenSSL 3.3.2, x86-64 | OpenSSL 1.1.1f, x86-64 |
|---|---|---|
| RSA 2048, verify | 21 µs | 45 µs |
| RSA 4096, verify | 68 µs | not published there |
| ECDSA P-256, verify | 80 µs | 152 µs |
| ECDSA P-384, verify | 817 µs | not published there |
| ECDSA P-521, verify | 799 µs | not published there |
| Ed25519, verify | 147 µs | not published there |

Neither source names its processor, and the 3.3.2 build is optimized for
size, so these give the order of magnitude and not a capacity. ngx_mruby has
not measured these times; the comparison with callgrind counts instructions
("JWT scenarios in the comparison" in
[docs/test](../../test/README.md#jwt-scenarios-in-the-comparison)). What follows
from them:

- With RS256, ES256 or Ed25519 a verification takes 20 to 150 µs. At 1000
  verifications per second, a worker spends 2 to 15 percent of its time.
- P-384 and P-521 take most of a millisecond in that build. OpenSSL has a
  faster implementation of some curves behind a build option
  (`enable-ec_nistp_64_gcc_128`). The reference recommends ES256 or
  Ed25519 where the operator can choose.
- OpenSSL's development branch for 4.2 makes the verification of Ed25519
  about twice as fast (its authors measured 2.4 times on one ARM
  processor).
- A client can send bad signatures on purpose, also with the name and the
  `keyid` of a real agent, which are public. The checks before the
  public-key operation do not stop those. One operation for a token and at
  most two for a request bound the work of each request, and `limit_req`
  bounds the requests when the verification is in an access handler, which
  runs after it. In the sample of 3.5, the verification chooses the limit
  and so runs before it: there, the guide counts the refusals with
  `:signature` of each address in a shared dictionary and treats an address
  above the limit as unsigned, without verifying.

The verification results are not cached by the gem. The reference says
how a script does it when the profile says that verification is the main
cost: the SHA-256 of the token as the key of a shared dictionary, the
claims as JSON as the value, only for good tokens, and a time to live of
at most 60 seconds and at most the rest of the token's life. A token that
is in that cache stays good for that time after its key was withdrawn.

### 4.7 The design principles of `AGENTS.md`

- One `mrb_state` per worker: the rules and keys are objects of that state
  that a request only reads. `RemoteKeys` replaces the whole set of a
  worker at once. What belongs to a request is in local variables or in
  `Nginx::Request#store`.
- No blocking: the only wait is `sub_request` and `Nginx::Async.sleep`. A
  file is read only in `mruby_init*`. The computation of 4.6 is not a
  wait, and its size is stated in the reference.
- Nothing fixed is prepared per request: algorithms, keys and the lists of
  issuers, audiences, names and components are prepared by `new`. A
  request allocates the decoded parts of its own token and its result.
- The existing performance: a configuration that does not use
  `Nginx::Signature` runs none of this code. The gem adds its classes to
  each `mrb_state`.

## 5. Choices and the reasons for them

### 5.1 An exception, not a boolean or a result object

lua-resty-jwt returns an object with `verified`, njs a boolean. In Ruby,
an object is true, so `if $tokens.verify(token)` on a result object would
let every token pass, and a returned `false` that a script does not look
at does the same. An exception that is not handled refuses the request.
Its cost is one object with a backtrace for each refused request.

### 5.2 The policy in an object that is made once

Keywords in each call would make a Hash for each request, and every
handler would have to repeat the policy. `new` checks the policy when
nginx starts, where `nginx -t` shows the error.

### 5.3 Algorithms, issuer and audience have no default

RFC 8725 requires that the caller can state the algorithms and that an
application that gets tokens for several audiences checks `aud`; the
implementations of section 2 leave most of this optional, and then a
missing line in the configuration is not visible. Here the line is there,
and `:any` says that nobody checks it.

### 5.4 No HMAC algorithms

`HS256` and its relatives are left out:

- The verifier of an HMAC holds the secret that creates tokens, so a
  gateway that only checks tokens could also issue them.
- The confusion of a public key with a secret cannot happen when only
  public keys exist.
- RFC 9068 recommends asymmetric algorithms for access tokens, and the
  draft of Web Bot Auth forbids HMAC.

The other side: a service that issues its own HS256 tokens cannot move to
this API. It validates them behind the gateway, as today. Adding them
later, as a class of keys of its own, would not change the API.

### 5.5 JWK Sets in Ruby over a location, not a directive

nginx's commercial module has directives for the key file, the request,
the cache and the leeway. Here `sub_request` and the shared dictionary
exist, and the location already gives TLS, timeouts and the resolver.
Making it a class of the gem, and not a sample, keeps the lock, the limit
for an unknown `kid` and the stale set out of every script. When worker
timers arrive, `RemoteKeys` can fetch ahead of `max_age` without a change
of its form.

`proxy_cache` on the location could hold the text as well. It was not
chosen, because each worker still has to learn that the text changed, and
a fetch for an unknown `kid` has to go around that cache under a limit. The
location has a cache for another reason, the fetches of canceled requests
(4.4), and only for 10 seconds, less than `retry_after`.

### 5.6 The operator lists the agents

The draft allows a verifier to fetch the keys from any URL that a request
names. Such a fetch lets a client choose where the server connects, which
the draft treats as a risk of its own (section 6.7), and a signature of an
unknown agent only proves that the sender controls some domain, which does
not decide a rate. So `WebBotAuth` knows the agents of its list and calls
every other one `:unknown_agent`. The draft allows this.

Discovery without a list can be added later, with its limits on addresses,
size and number.

### 5.7 Web Bot Auth as a class, although it is a draft

`HTTPMessage` alone would leave the binding of the key to the agent's URL,
the two forms of `Signature-Agent` and the thumbprint to each script, and
the draft shows what goes wrong when a key is looked up by its id alone.
The class follows revision -01 of 2026-10-29. The reference names the
revision and says that the class follows the draft until it is an RFC,
also in a minor release of v3.

### 5.8 Received values and not nginx's variables

A script could build the signature base from `Nginx::Request` as it is.
`uri` is normalized, `unparsed_uri` can be assigned, and `hostname` has no
port. A wrong source does not always fail: it can also let a changed
request pass. Section 4.5 fixes the source of each component in C.

### 5.9 A parser of its own for Structured Fields

RFC 9421 (section 7.5.3) asks for a fully compliant parser: one that is
careless with quotes lets a client add lines to the signature base. No gem
of the default build has one. It is about four types and one inner
list, in C because it reads every byte, with the test suite of the HTTP
working group (section 7).

## 6. What it leaves out

- Creating signatures: tokens for a backend, `Accept-Signature`, signed
  requests of the gateway as an agent, signed responses. It needs private
  keys in the workers, with rules of their own for loading and protecting
  them, and none of the uses of section 1 needs it. A token for a backend
  that the gateway holds as a secret works today.
- HMAC algorithms (5.4), `none`, `ES256K`, Ed448 and ML-DSA. ML-DSA is the
  first candidate for a later version; OpenSSL has it since 3.5.
- JWE and nested tokens.
- OpenID Connect: discovery, sessions, login. Introspection (RFC 7662) is
  a use of `sub_request` with a body.
- Of RFC 9421: responses (`@status`, `req`), trailers (`tr`), and the
  component parameters `sf` and `bs`, and `@query-param`. A signature that
  covers one of them gives `Unverified` with `:unsupported`, not
  `Invalid`. `key` is included, which `Signature-Agent` needs.
- The signature of a key directory over its own response, which the draft
  recommends to servers and leaves to verifiers. The keys here come over
  a verified TLS connection from a host that the operator named.
- The cache headers of a JWK Set: `max_age` of `RemoteKeys` decides.
- Verification in another thread.
- The ROCA weakness of RSA keys that some hardware made: `Keys` does not
  look for it. The issuer replaces such a key.
- A comparison of Strings in constant time. Everything that is compared
  here is public: a token's signature is checked with a public key. A
  script that compares an HMAC of `Digest::HMAC` needs such a comparison;
  it belongs to that gem and is a proposal of its own.
- v2: the v2 line takes no new features.

## 7. Acceptance tests

Configurations and cases of their own (`test/conf/conf.d/`,
`test/t/cases/`), on ports that are free on `master` and on `next`. Keys,
tokens and signatures are made at run time with the `openssl` command, as
the TLS cases do; the repository holds none, also not those of an RFC.

`test/t/cases/signature.rb` runs 5 to 9, 14 and 15 for `Keys` and `JWT`;
`test/signature/vectors.rb` runs 1 to 4; and `test/signature/random_inputs.rb`
gives the random inputs of 16 to the code for base64url, JSON and Structured
Fields
([docs/test](../../test/README.md#published-vectors-for-nginxsignature)).
`test/t/cases/signature_remote_keys.rb` runs 10 and the part of `RemoteKeys` of
15, with two workers and two reloads in a mode of
`test/t/cases/_workers.rb`. `test/t/cases/signature_http_message.rb` runs 11 to
14 for `HTTPMessage` and `WebBotAuth`, and
`test/t/cases/guide_signed_agents.rb` the limits of 13 with the sample of the
guide.

With the published vectors, a script that downloads them by URL, compares
their SHA-256, runs them, and skips when it cannot reach the site:

1. RFC 7515, appendices A.2 to A.4 (RS256, ES256, ES512), and RFC 8037,
   appendices A.4 and A.5 (Ed25519) are verified; appendices A.1 (HMAC),
   A.5 (`none`) and E (`crit`) of RFC 7515 are refused with their reasons.
   The thumbprints of RFC 7638 and of RFC 8037, appendix A.3.
2. Wycheproof: `ed25519_test.json`, the `p1363` files of P-256, P-384 and
   P-521, `json_web_signature_test.json` and `json_web_key_test.json`, for
   the algorithms of 3.1.
3. RFC 9421, appendix B.2: B.2.6 (Ed25519) and B.2.1 to B.2.3 (RSA-PSS)
   are verified with a policy that accepts their age. The vectors of
   appendix E of the Web Bot Auth draft, the dictionary and the String
   form. RFC 9530, appendix D, for the digests.
4. The tests for dictionaries, items, strings and parameters of the HTTP
   working group's suite for Structured Fields, parsing and serializing.

In the suite, over HTTP with real answers:

5. For each algorithm of 3.1, a token that is accepted and gives its
   claims, and the same token with one bit changed in the header, the
   payload and the signature, refused.
6. Each row of the table of 4.3, with its reason: `none`, `None`, `HS256`
   with the public key as the secret, `RS256` with an EC key, a key with
   `use: enc`, `crit`, five parts, the JSON form, padding, a space, set
   bits after the last byte, duplicate names in the header and the
   payload, 33 levels, invalid UTF-8, one byte above `max_size`.
7. `exp`, `nbf` and `iat` one second inside and outside of `leeway`,
   missing, a String, and a number that is too large for a Float; `aud` as
   a String, an Array, an empty Array and an object; an `iss` that differs
   in one final slash.
8. `JWT.new` without `algorithms:`, `issuer:` or `audience:`, and with
   `none` or `HS256`: `nginx -t` fails and names the argument.
9. `Keys`: PEM and JWK of each type; RSA of 1024 bits, a point that is not
   on its curve, the Ed25519 keys of small order and with a `y` of 2^255 - 19
   or more, a set with an unknown `kty`, a set in which every key
   carries a private part, 65 keys, two keys with one `kid`.
10. `RemoteKeys`, with a key server that counts its requests: one fetch
    for 20 requests at once and two workers at the start; no second fetch
    until `max_age`; a new key is found by its `kid`; 1000 unknown ids
    cause one fetch in `retry_after`; requests that bring the `kid` of a new
    key at the same time all pass with one fetch; 500, a timeout, broken JSON,
    a redirect, and a set with no keys or none that can be used keep the old
    keys, and `Unavailable` comes after `stale`; a
    client that closes its connection during the fetch does not stop the
    next request, and with `proxy_ignore_client_abort` the fetch itself; a
    client that goes on canceling HTTP/2 requests keeps neither the first set
    away nor a withdrawn key in use; of two fetches at a time, the set of the
    one that began later stays; a
    set above `subrequest_output_buffer_size` leaves the old
    keys in use for the other requests; the key server sees no
    `Authorization` and no `Cookie`.
11. `HTTPMessage` over HTTP/1.1, HTTP/2 and HTTP/3: a target with percent
    encoding, `//`, `/../`, an empty query and a query without a path; a
    target in absolute form; a port in `Host`; a covered field in two
    lines, with tabs around its value, and empty; a rewrite and a script
    that change the URI before `verify`.
12. Refused: a component missing from the signature, a covered field
    missing from the request, another `Host` that reaches the default
    server, a time outside `max_age`, `expires` in the past, a wrong
    `alg`, an identifier twice, a body that does not match its digest.
    Two signatures, the first bad and the second good: accepted. Three
    candidates: the third is not verified.
13. `WebBotAuth`: both forms of `Signature-Agent`; a key of agent A in a
    request that names agent B is `:unknown_key`; an agent that is not in
    the list; a `Signature-Agent` that the signature does not cover; a key
    after its `exp`; the limits of section 3.5 see the agent only when the
    signature is good.
14. After every refusal, the error log at level `debug` of the module and
    the answer hold no part of the token, the claims or the signature.
15. `JWT` and `Keys` in a `stream {}` handler, and `RemoteKeys` there
    raises. A build without `--with-http_ssl_module` runs 5 to 9.
16. The suite passes under valgrind with every `ERROR SUMMARY` at 0
    errors and under AddressSanitizer and UndefinedBehaviorSanitizer
    without a report, 1 to 4 included; in addition, random bytes and
    shortened and changed copies of good inputs go to the base64url, JSON
    and Structured Fields code under the sanitizers.

## 8. Pull requests, documentation and measurement

It does not fit in one pull request. Three to `next`, in this order, each
with its tests, reference, Japanese text and release notes:

1. The gem with `Keys` and `JWT`, and the guide
   [Verify access tokens in nginx](../../guides/verify-tokens.md). It needs
   nothing of the other parts of step 9. Done.
2. `RemoteKeys`, after part (b) of step 9, with the guide of MCP tools
   changed from its stand-in to a token that the gateway verifies. Done.
3. `HTTPMessage` and `WebBotAuth`, with the guide
   [Tell signed agents apart](../../guides/signed-agents.md). Done.

Documentation:

- `docs/class_and_method/README.md`: a section for each class, the row in
  "Where the methods work", the reasons, what may be logged, the times of
  4.6 and the example of a cache.
- [Authorize MCP tools per tenant](../../guides/mcp-tool-authorization.md)
  and its Japanese version: the validation in the gateway, the audience
  against the `resource` of the metadata, and what the introspection still
  does better (a token that was revoked is refused at once).
- [Tell signed agents apart](../../guides/signed-agents.md) and its Japanese
  version, with the configuration of 3.5.
- `docs/reference/build.md` (the gem and OpenSSL), `docs/releases/v3.0.0.md`
  and `v3.0.0.ja.md` under "New features", `docs/HANDOFF.md`, the plan and
  the rows of [edge-control.md](../edge-control.md); this proposal moves to
  `archive/` with the last one.

Measurement, under "Design principles" of `AGENTS.md`:

- The comparison with callgrind: the existing scenarios show that a
  configuration without signatures does not change. New scenarios
  `jwt_es256`, `jwt_ed25519` and `http_signature`, with keys and tokens
  made at the start of the run, in the default set of `test/perf/perf.rb`.
  Their first comparison has no base; the report gives the instructions
  of each request and how much of them is `libcrypto`.
- `openssl speed` for the algorithms of 4.6 on the machine and version of
  that run, quoted with the processor, replaces the published numbers in
  the reference.
- The memory of a worker after 100000 good and 100000 refused tokens, and
  after 1000 changes of the key set, in the soak test.

## 9. Sources

Read on 2026-12-22.

Standards and drafts:

- RFC 7515 (JWS), 7517 (JWK), 7518 (JWA), 7519 (JWT), 7638 (thumbprint),
  8037 (Ed25519 in JOSE), 8725 (best current practices for JWT), 9068
  (JWT access tokens), 9864 (fully specified algorithms), 9421 (HTTP
  Message Signatures), 9530 (digest fields), 9651 (Structured Fields,
  which replaces 8941) and 6750 (bearer tokens):
  https://www.rfc-editor.org/rfc/rfc7515 and the same form for the others.
- The successor of RFC 8725, draft-ietf-oauth-rfc8725bis-10 of 2026-11-23:
  https://datatracker.ietf.org/doc/draft-ietf-oauth-rfc8725bis/
- Web Bot Auth, draft-ietf-webbotauth-httpsig-protocol-01 of 2026-10-29,
  sections 5.2 to 5.5, 6.4 to 6.10 and appendices B, C and E:
  https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/
- MCP, authorization, revision 2026-07-28:
  https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization

Implementations:

- nginx commercial module:
  https://nginx.org/en/docs/http/ngx_http_auth_jwt_module.html
- Envoy, `main` at `41dddb2e5`:
  https://github.com/envoyproxy/envoy/blob/main/api/envoy/extensions/filters/http/jwt_authn/v3/config.proto
- lua-resty-jwt, `master` at `28775d72c`:
  https://github.com/cdbattags/lua-resty-jwt
- lua-resty-openidc, `master` at `ff506afa6`:
  https://github.com/zmartzone/lua-resty-openidc/blob/master/lib/resty/openidc.lua
- Kong, `master` at `a9e130eed`:
  https://github.com/Kong/kong/tree/master/kong/plugins/jwt and
  https://developer.konghq.com/plugins/openid-connect/reference/
- njs: https://nginx.org/en/docs/njs/reference.html and
  https://github.com/nginx/njs-examples/tree/master/njs/http/authorization
  (`master` at `d5de982e5`)
- Cloudflare:
  https://developers.cloudflare.com/bots/reference/bot-verification/web-bot-auth/
  and https://github.com/cloudflare/web-bot-auth (`main` at `160358099`)
- Google's agent:
  https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent

OpenSSL and nginx:

- `EVP_DigestVerifyInit(3)`, `EVP_PKEY_fromdata(3)`, `EVP_PKEY_check(3)`,
  `EVP_SIGNATURE-ED25519(7)`, `providers/fips/fipsprov.c`, `INSTALL.md`
  and `CHANGES.md`, `master` at `0e20b3568`:
  https://github.com/openssl/openssl; the change of Ed25519:
  https://github.com/openssl/openssl/pull/32777
- `openssl speed`, version 3.3.2, output of 2024-12-21:
  https://gist.github.com/calvinbui/4d135393004e43a4d67a16869c7dd10d, and
  version 1.1.1f:
  https://www.feistyduck.com/library/openssl-cookbook/online/openssl-command-line/performance.html
- nginx 1.31.11: `ngx_http_request.c`, `ngx_http_parse.c`,
  `ngx_http_core_module.c`, `ngx_http_variables.c`,
  `ngx_http_postpone_filter_module.c`, `v2/ngx_http_v2.c`:
  https://nginx.org/download/nginx-1.31.11.tar.gz

Test vectors that are not in an RFC or draft above:

- Wycheproof, `main` at `cb2308fa3`:
  https://github.com/C2SP/wycheproof/tree/main/testvectors_v1
- Structured Fields, `main` at `d2631437a`:
  https://github.com/httpwg/structured-field-tests

Not confirmed:

- The times of 4.6 on a named processor, and the cost of the Ruby part of
  a verification.
- Which algorithms a validated FIPS module approves.
- Whether the agents that announce Web Bot Auth sign as their pages say;
  no signed request of theirs was examined.

## 10. What the implementation of signed requests changed

What the third pull request found, and how it differs from sections 3.4, 3.5
and 4.5:

- **The keys of a policy** are a `Keys` or a `RemoteKeys`, for `HTTPMessage` as
  well as for each agent of `WebBotAuth`. A `RemoteKeys` fetches again when no
  key has the `keyid` of the signature. For an agent, it fetches when no key that
  can be used now, by its `nbf` and `exp`, has the thumbprint.
- **`keyid` of the result** is the id of the key that verified the signature,
  also when the signature does not name it, and `nil` only for a key without an
  id. With the parameter of the signature, as designed, a client could leave it
  out and so escape a limit or a refusal that a handler applies by `keyid`.
- **The agent before the algorithm.** A signature of an agent that is not in the
  list is `Unverified` whatever its `alg` says. For a known agent, an algorithm
  that the policy does not accept is `:algorithm`.
- **Components of a response**, `@status` and the parameter `req`, are
  `:coverage`, and not `:unsupported` as in section 6: a request never has them,
  so the signature is not one of this request. `@query-param`, `sf`, `bs` and
  `tr` are `:unsupported`.
- **An ambiguous key**: without `keyid` and `alg`, a set in which more than one
  key or algorithm fits is `:key` or `:algorithm`. Nothing is tried in turn.
- **`Signature-Agent`** is compared byte for byte with the URLs of the list; the
  draft compares normalized URLs without the query. A member of the field that
  has parameters is `:coverage`.
- **The body** is compared only when it is in memory. A body that nginx has
  written to a temporary file is `:too_large`, because the worker would block on
  the file. A body that nginx passed on without keeping it
  (`proxy_request_buffering off`) or threw away raises `RuntimeError`: it would
  look like an empty one in a filter, in a log handler and, after an internal
  redirect, in every handler. So the size of what nginx has is compared with the
  size that the client sent.
- **A request that ended early** raises `RuntimeError` in a log handler. nginx
  has freed the buffer with its target then.
- **A field** has at most 32 members, besides the limits of 4.5.
- **The count of refusals** in the guide counts every `Invalid` but `:missing`,
  not only `:signature` (4.6). The error is the first `Invalid` of the two
  signatures of a request, so a client could put an expired one before the bad
  one.
- **The error of a request with two signatures** is an `Invalid`, when one of
  them is, before an `Unverified` or an `Unavailable`. With that of the first
  one, as in section 4.5, a client could put a signature of an unknown agent
  before a bad one, and no handler would refuse or count the verification of the
  bad one.

# Tell signed agents apart

New in v3.0.0; you can try it in the pre-releases since v3.0.0-rc.5. Some
crawlers and agents sign their requests with HTTP Message Signatures (RFC
9421), in the form that a draft of the IETF calls Web Bot Auth. The signature
shows which agent sent the request.
[`Nginx::Signature::WebBotAuth`](../class_and_method/README.md#nginxsignaturewebbotauth)
verifies it in a handler, so that a limit, an answer or a line of the log can
depend on the agent.

## What v2 cannot do

A configuration of v2 can tell a crawler from another client by its
`User-Agent`, which every client can copy, or by its address, for which someone
has to keep the list of the addresses of each agent. No method of the default
build of v2 verifies a signature that was made with a private key.

## What v3 gives

- `Nginx::Signature::WebBotAuth.new` takes the agents that you know, each with
  its URL and its public keys, and the names of your server (`authority:`).
- [`Nginx::Signature::RemoteKeys`](../class_and_method/README.md#nginxsignatureremotekeys)
  fetches the keys from the URL of the agent, keeps them in a shared
  dictionary for all workers, and finds a new key of the agent by itself.
- `verify` checks the signature, its times and the name of the server that it
  was made for, and returns an object with the URL of the agent. It raises an
  exception when one of them does not hold.
- The exception says which of two cases it is. `Invalid`: the signature is
  wrong, expired or for another server. `Unverified` and `Unavailable`: the
  agent or its key is not known here, and the signature may be good.

## The sample

The server answers `/search` with two limits: ten requests a minute for each
address without a good signature, and 20 a second for each agent. The rewrite
handler verifies the signature and writes the URL of the agent into `$agent`,
and nginx chooses the limit by that variable.

An agent publishes its keys in a directory at a URL of its own and writes this
URL into the header `Signature-Agent`. nginx fetches the directory through the
location `/_agents/example`, once for all workers. `__NGXDOCROOT__` is the
directory into which `test.sh` writes the certificate; write yours there.

All servers of the `http` block share the constants, so the agents are in a Hash
under the name of the server. For another site, copy the `server` block and write
its name in `server_name` and in `site`: nginx does not start while two servers
have the same name there.

```sample
label: development
case: test/t/cases/guide_signed_agents.rb
conf: test/conf/conf.d/120-guide-signed-agents.conf
script: test/html/guide_signed_agents.rb
request: test/html/guide_signed_agents.request
response: test/html/guide_signed_agents.response
```

The case makes the key of an agent when it runs, signs the request, puts the
signature and its parameters in place of the words in capital letters, and
compares the response. It also checks that

- the request of the agent gets the answer for a client without a signature, and
  not 403, while its directory cannot be fetched. So does the request of an
  agent that is not in the list;
- a key that the agent adds to its directory is accepted without a reload of
  nginx;
- a request of the agent is still answered when its address has used up the
  limit for clients without a signature;
- a bad signature gets 403, also when one that cannot be judged comes before it.
  After ten of them in a minute, nginx verifies nothing more for that address, and
  its requests count as those without a signature;
- a client that asks for `/_agents/example` itself gets 404, because the location
  is `internal`.

## What to keep in mind

- **Web Bot Auth is a draft.** The class follows revision
  [-01](https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-01.html)
  of draft-ietf-webbotauth-httpsig-protocol, of 2026-10-29. Until the draft is an
  RFC, the class follows its later revisions, also in a minor release of v3, and
  an agent may sign as an earlier or a later revision says.
- **A signature names the agent and says nothing else about it.** It does not
  show that the agent means well or that it may read something. Use it to choose
  a limit or an answer, and not to give access to private data. A signature that
  covers only the name of the server, which is the default of `components:`, is
  good for every URL of the server until it expires, and whoever has read it can
  send it again. Therefore accept signed requests over TLS only.
  [The reference](../class_and_method/README.md#nginxsignaturehttpmessage) says
  how to ask for a signature that covers more, and how to refuse the same
  request twice.
- **List the agents yourself.** nginx fetches no keys from a URL that a request
  names, and treats an agent that is not in the list as a client without a
  signature. A signature that has expired or is for another server gets 403
  whoever made it, because `verify` checks this before it looks up the agent. To
  add an agent, write a location for its keys, with the URL of its directory in
  `proxy_pass` and in `proxy_cache_key`, a `RemoteKeys` with the name of that
  location, and its URL. Where `proxy_pass` has the name of an `upstream`, the
  location also needs the host of the agent
  ([the reference](../class_and_method/README.md#nginxsignatureremotekeysverifyalgorithm-signature-data-kid--nil---true)
  says in which directives). The URL is compared byte for byte with the one in
  `Signature-Agent`. The draft uses the URL of the directory itself; some agents
  write only the first part, `https://agent.example`. When an agent uses both,
  list both with the same `RemoteKeys`.
- **Write the names of your own server into `authority:`.** An agent signs
  requests for many sites. With `:any`, one of these sites could send a signed
  request on to yours, and it would count as one of the agent.
- **Verify the certificate of the agent's server.** Whoever answers in its name
  chooses the keys, and `proxy_pass` does not check the certificate unless
  `proxy_ssl_verify on` is written.
- **Keep the count of the refused signatures.** `limit_req` runs after the
  rewrite handler, so it does not see a request that the handler refuses. A
  request costs one verification for each of its signatures, at most two, and
  without the count a client can send as many as it likes. The count is for an
  address: when a client of the same address sends bad signatures, an agent
  behind that address is treated as unsigned as well for the rest of the minute.
  The count is for bad signatures only: a request with a good one is verified
  each time, before `limit_req` can refuse it.
  Over IPv6, a client often has many addresses, and a count for each address
  holds it back less. Behind another proxy, let the
  [realip module](https://nginx.org/en/docs/http/ngx_http_realip_module.html) set
  the address of the client first.
- **At most 64 requests wait for the keys of an agent** (`max_waiting:` of
  `RemoteKeys`), each for up to two seconds for each of its signatures. A request
  with two signatures can wait twice, and then counts twice. While nginx fetches a
  directory, the next requests with a key that it does not know go on at once as
  requests without a signature, also one of the agent with a key that it has just
  added.
  `limit_req` and `limit_conn` do not bound the requests that wait here, because
  they run after the rewrite handler.
- **Put the handler into the location and not into the `server` block.** nginx
  runs a rewrite handler of the `server` block also for the request that fetches
  the keys. `verify` raises `RuntimeError` in that request, so a handler that
  calls it there makes the fetch fail, and there are no keys.
- **Where TLS ends in front of nginx**, `Host` has to arrive as the agent sent it,
  and `scheme: "https"` tells the class which scheme the agent used.
- **A key that the agent withdraws** is accepted until nginx has fetched a new
  directory, for up to ten minutes and a day. The points on `RemoteKeys` in
  [Verify access tokens in nginx](verify-tokens.md#what-to-keep-in-mind) hold
  here as well: every directive of the location, its cache, `verify` as the first
  thing that the handler waits for, what is left over HTTP/3, and a restart to
  drop a key at once.
- **Do not log the signature.** The URL of the agent and the `reason` of the
  exception may go to a log. The header fields of the signature may not: whoever
  reads them can send them again until they expire.
- **Some signatures cannot be judged**, for example one that covers
  `@query-param`, which the class does not support. The request goes on as one
  without a signature.
  [The reference](../class_and_method/README.md#nginxsignaturehttpmessageverifyrequest---verified)
  lists what is not supported.
- The verification is computation, and the worker serves nothing else meanwhile.
  [The reference](../class_and_method/README.md#failures-of-nginxsignature) has
  the order of magnitude.

A partner that signs the requests to your API can use a signature of its own
form, for example one that covers the method, the URL and the body:
[`Nginx::Signature::HTTPMessage`](../class_and_method/README.md#nginxsignaturehttpmessage)
verifies it. For the users of an API, see
[Verify access tokens in nginx](verify-tokens.md).

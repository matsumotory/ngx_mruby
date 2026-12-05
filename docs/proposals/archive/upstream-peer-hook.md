# Upstream peer hook and the first-byte deadline

Status: implemented in [#899](https://github.com/matsumotory/ngx_mruby/pull/899),
merged into `next` on 2026-11-30 (`efe5338c2`), and archived on 2026-12-06. It was
designed on 2026-11-30 for part (c) of step 7 of [the plan](../v3-plan.md)
(section 6). Every section shipped; the specification is now
[mruby_upstream_first_byte_timeout](../../directives/README.md#mruby_upstream_first_byte_timeout).
What "Not in this pull request" of section 4 leaves out, the balancer API
first, is in the row "Ruby balancer API" of the plan.

## 1. What it is for

A model API can accept a request and then send nothing. nginx has one timeout
for a silent upstream, `proxy_read_timeout`, and it is the time between two
reads: a proxy of model APIs has to set it above the longest pause of a stream
(Claude Code allows 300 seconds without a byte), so a request that gets no
answer at all waits for that long before nginx tries the next server.

`mruby_upstream_first_byte_timeout` bounds the wait for the response header
alone. After the header, only `proxy_read_timeout` counts.

## 2. What others do

(read on 2026-11-30; URLs in section 9)

| | The bound |
|---|---|
| nginx | `proxy_connect_timeout`, `proxy_send_timeout` and `proxy_read_timeout`, each between two operations; `proxy_next_upstream_timeout` bounds the time in which another server is tried, not an attempt |
| OpenResty | `ngx.balancer.set_timeouts(connect, send, read)` in `balancer_by_lua`, for the current attempt and the later ones of the request: it sets nginx's own three timeouts, so the read timeout is the one between two reads, for the header and the body alike |
| Envoy | `per_try_timeout` per attempt, which counts only before any part of the response is sent to the client, normally after the response header; it starts once the router has the whole request and a connection of the pool. `per_try_idle_timeout` goes on after the header |
| Here | from the choice of the server to the end of the response header, per attempt, so with the connection and the TLS handshake |

## 3. Directive

```nginx
location /v1/ {
    mruby_upstream_first_byte_timeout 20s;
    proxy_read_timeout 600s;
    proxy_next_upstream error timeout non_idempotent;
    proxy_pass http://model_api;
}
```

- Syntax: `mruby_upstream_first_byte_timeout TIME;`, default `0` (no deadline),
  context `http`, `server`, `location`, inherited as nginx's own timeouts are.
- The time starts when nginx has chosen the server of an attempt, so it
  includes the connection, the TLS handshake, the sending of the request and
  the wait. It ends when nginx has read the whole header of the final response
  (a 103 does not end it). Each attempt has the whole time.
- When it ends without a header, nginx does what it does after its own read
  timeout: the server counts as failed (`max_fails`), `proxy_next_upstream
  timeout` sends the request to the next server (a POST only with
  `non_idempotent`), and otherwise the client gets 504. `error.log` has
  nginx's line `upstream timed out (110: ...) while reading response header
  from upstream` (during a TLS handshake, `while SSL handshaking to upstream`),
  and before it a line at `info` that names the directive, the time and what
  nginx was doing.
- nginx's own timeouts stay, and the first one that ends counts.
- With `proxy_request_buffering off`, and always with `grpc_pass`, nginx passes
  the request body on as the client sends it, so the client may be what is
  slow. From the moment nginx starts to send such a request until it has sent
  the whole body, the time starts again when it ends; after that it runs once
  more from the end in which nginx first sees that the body is sent. The
  deadline after the body is then between one and two times TIME. Before nginx
  starts to send the request, and for a request without a body or with one that
  nginx had read whole by then, the deadline is TIME as otherwise. A server
  that stops reading the body, also when the client has sent all of it, or
  that keeps the HTTP/2 window of a gRPC request closed, is given up by
  `proxy_send_timeout` (`grpc_send_timeout`), which nginx counts only while it
  waits for the server to take more (section 8).
- It works for all modules that use nginx's upstream: `proxy_pass`,
  `fastcgi_pass`, `uwsgi_pass`, `scgi_pass`, `memcached_pass`, `grpc_pass`.
- It works for an `upstream {}` block and for an address written in one of
  these directives (`proxy_pass http://127.0.0.1:8080;`). It does not work for
  an address that nginx takes from a variable or resolves at request time,
  because nginx makes that peer without a function that a module can wrap. A
  variable whose value names an `upstream {}` block, or the address and port of
  another directive, has the deadline: nginx then uses that upstream. A main
  request without the deadline for this reason logs a line at `warn` that says
  so, at its end, if the location in which it ends has a time. After an
  `error_page`, that may be another location than the one of the attempt
  (section 8). An `upstream {}` block with `server NAME resolve;` and `resolver`
  has the deadline.

## 4. The hook

- After nginx has read the configuration (the module's postconfiguration, which
  runs after the `init_main_conf` of all modules, so after the keepalive,
  sticky and zone modules have set theirs), when a directive sets a time,
  ngx_mruby replaces `peer.init` of every upstream configuration with its own
  function. Where no directive sets a time, nothing is replaced.
- For an `upstream {}` block (`srv_conf` is set) the original function is kept
  in the block's server configuration of ngx_mruby. An implicit one (an address
  in `proxy_pass`) has no server configuration: its original is always
  `ngx_http_upstream_init_round_robin_peer`, which is checked before it is
  replaced. One with another function is left as it is, and nginx logs a
  warning about it when it reads the configuration.
- `peer.init` of ngx_mruby calls the original. When the location of the request
  has no deadline, that is all it does. Otherwise it keeps `peer.data` and the
  functions `get`, `free`, `notify`, `set_session` and `save_session` of the
  original in a struct in the request's pool, and sets its own, which call the
  original ones with the original `data`, in the same way as
  `ngx_http_upstream_keepalive_module.c` does (`notify`, `set_session` and
  `save_session` only where the original has one). The struct holds a pointer
  to the request and to its `ngx_http_upstream_t`, and an `ngx_event_t` for the
  timer.
- `get`: calls the original, and starts the timer when it returns `NGX_OK` or
  `NGX_DONE` (a connection from the keepalive cache). Nothing else.
- `free`: deletes the timer when it is set, then calls the original. It runs at
  the end of each attempt and at the end of the request, so no timer is left
  when the request's pool is destroyed.
- The timer handler: returns when `u->state->header_time` is not
  `(ngx_msec_t) -1` (the header has come; the timer is not deleted at that
  point, which costs one event in a stream that goes on) or when
  `u->peer.connection` is NULL. Otherwise it logs, sets `timedout` of the read
  and of the write event of the connection (the TLS handshake checks the write
  event) and calls the handler of the read event, as nginx's timer does. That
  is `ngx_http_upstream_handler` or `ngx_ssl_handshake_handler`; both end in
  `ngx_http_upstream_next(..., NGX_HTTP_UPSTREAM_FT_TIMEOUT)`. nginx's functions
  do the rest. The handler does not touch the request after that call: it may
  have been freed.
- A handler of the log phase, added with the hook, logs the warning about an
  address that nginx resolves at request time: the location has a deadline, and
  the request has a peer (`u->peer.get`) without an upstream configuration
  (`u->upstream`). In a configuration without the directive it does not exist.
  A subrequest passes the log phase only with `log_subrequest on`.
- No mruby API is called anywhere in the hook.
- Per-request state is in the request's pool, nothing on the configuration.

### Not in this pull request

The balancer API (`mruby_upstream_balancer`), reading the deadline from Ruby,
stream, a deadline per attempt that a script sets. The hook is the place where
they attach.

## 5. Compatibility

The versions that the build matrix builds, 1.30.6 and 1.31.8, read side by side
(`ngx_http_upstream.[ch]`, `ngx_http_upstream_round_robin.c`,
`ngx_event_connect.h`, the keepalive, sticky, zone and algorithm modules):

| | 1.30.6 | 1.31.8 |
|---|---|---|
| `ngx_peer_connection_t` | `get`, `free`, `notify`, `set_session` and `save_session` as used here | the same, and `sndbuf`, which is not used here |
| `notify` of HTTP upstreams (`NGX_HTTP_UPSTREAM_NOTIFY_HEADER`) | called by `ngx_http_upstream_process_header`; set by `sticky learn ... header` | also set by `least_time` (new) |
| `ngx_http_upstream_state_t.header_time` | `(ngx_msec_t) -1` from the start of an attempt until the header is read | the same |
| `keepalive` of an `upstream {}` block | 32 connections with `local` where the block sets none | the same file |
| the sticky module | | the same file |
| `ngx_http_upstream_conf_t.ignore_input` | does not exist | set by the new tunnel module: `ngx_http_upstream_process_header` then runs once the request is sent, so the deadline bounds the connection |

nginx 1.26.3 does not call `notify` in HTTP upstreams, and has `header_time`.

The static and the dynamic module: the functions used are exported by nginx
(`ngx_http_upstream_init_round_robin_peer`). nginx's signature check refuses a
dynamic module when one of the values that it compares (`ngx_module.h`) differs.
One of them is `NGX_HTTP_SSL || NGX_COMPAT`, so with `--with-compat` in both, an
nginx with `--with-http_ssl_module` loads a module that was configured without
it, and its peers have `set_session` and `save_session`. The two are therefore
compiled under the condition under which nginx declares them
(`NGX_SSL || NGX_COMPAT`), not under `NGX_HTTP_SSL`, and are replaced only where
the peer has them: an nginx without `--with-http_ssl_module` leaves them NULL.
The suite has no case for this. It builds nginx and the module in one
configuration, and the case would configure and compile a second nginx and a
second module in each run. It was checked by hand with both versions; the pull
request has the commands and the answers.

`NGX_SSL` is not among the values. Without `--with-compat`, an nginx with
`--with-stream_ssl_module` and without `--with-http_ssl_module` therefore loads
a module that was configured without SSL, although `ngx_connection_t` and
`ngx_peer_connection_t` differ between the two. No code of a module can help
there: without `--with-compat`, a module needs the configure arguments of the
nginx that loads it.

## 6. Tests

`test/t/cases/upstream_first_byte_timeout.rb`. The mode `first_byte` of
`test/t/cases/_workers.rb` runs an nginx with a master process and one worker
(`test/conf/workers/first_byte.conf`, the ports of the other modes), and
`test/t/cases/_first_byte.rb` the upstream servers, on free ports, that answer
late, in parts or never. The deadlines that end are 1 and 3 seconds, two that do
not end are 20 seconds, the waits that end without a deadline 3.5 seconds, and
nginx's own timeouts 30 seconds. The lower bounds of the seconds say that a time
does not end early. The upper bound, 20 seconds, tells a 504 of the deadline from
a 504 of nginx's own timeouts and nothing else, so that a slow machine does not
reach it: that a request had no deadline shows in its 200, and which configured
deadline it had in the log. That a deadline does not end late shows only for two
attempts and for a reused connection, whose locations have a
`proxy_read_timeout` just above the deadline.

1. An upstream that sends no header for longer than the deadline: 504, and the
   two lines of the log.
2. A header at once and a body that takes longer than the deadline, in chunks
   and with one pause that is longer than the deadline, buffered and not: 200
   with the whole body.
3. A part of the header and then nothing: 504.
4. A listening socket with a full backlog: 504, also with
   `proxy_request_buffering off`. Skipped where the system answers a connection
   to such a socket (Linux does not).
5. A TCP server that accepts and never answers the TLS handshake, with
   `proxy_pass https://`: 504.
6. A slow server and a backup in an `upstream {}` block, with
   `proxy_next_upstream timeout`: 200 from the second, `$upstream_status`
   `504, 200`, `$upstream_addr` in that order. With `max_fails=1`, the slow one
   is then not asked. Two servers that do not answer: `504, 504`, after two
   deadlines; the log has both attempts as given up by the directive, and not by
   the `proxy_read_timeout` of 1.5 seconds of that location.
7. A POST: 504 and one attempt without `non_idempotent`; the body replayed and
   200 with it.
8. The same request in a location without the directive, in the same
   configuration: 200 after the long wait.
9. `0` under a deadline turns it off; the values of `http`, `server`, an outer
   location and an `if` are inherited, as the log has them.
10. `keepalive` (explicit, with `local` and the default one) and
    `mruby_upstream_keepalive`: a connection is reused after a request whose
    header came in time, the deadline applies to a reused connection, as the log
    has it before the `proxy_read_timeout` of 4.5 seconds of that location, and
    a connection that was given up is not reused. A TLS session is reused, and
    the algorithms (`least_conn` with a zone, `hash`, `ip_hash`, `random`,
    `sticky cookie`) have the deadline. `sticky learn ... header` gets the
    header through `notify`.
11. An address from a variable: no deadline, 200 after the wait, and the `warn`
    line; with `proxy_cache`, one line for the request that fills the cache and
    none for the one that is answered from it; a variable that names an
    `upstream {}` block: 504.
12. `proxy_request_buffering off` with a client that sends the body for longer
    than the deadline: 200, and 504 not before one deadline after the body when
    no answer comes.
13. `fastcgi_pass`, `uwsgi_pass`, `scgi_pass`, `memcached_pass`, `grpc_pass`
    and `proxy_http_version 2`, each with a server that never answers: 504. The
    server never speaks HTTP/2, so these are the wait after nginx's preface.
14. `error_page 504 = @name` to another upstream with the deadline: each of the
    two has its own time.
15. A client that goes away while nginx waits: nginx closes the upstream
    connection before the deadline, and nothing is left (the timer, the
    connection), seen by the log, a following request and the sanitizer.
16. `Nginx::Async::HTTP.sub_request` to such a location: the result that the
    script sees is the one of nginx's own read timeout.
17. `nginx -s quit` while a request waits: the request gets its 504, and the
    worker ends after it. A reload while a request waits whose deadline is still
    far away: the old worker answers it, and ends without waiting for the timer.
18. `nginx -t` refuses a time that is not a time, a second directive in the
    same block, and the directive in a wrong context.

- The red run: the tests against the base without the directive cannot start
  (unknown directive), so they are shown to fail by mutations of the new code:
  no timer, no `timedout` on the write event (case 5), no check of
  `header_time` (case 2), the timer not deleted in `free` (case 15, under
  ASan), the hook not installed for an implicit upstream (case 1), and others.
  The pull request has the results.
- Soak scenario `agent_first_byte`: attempts that are given up and go to the
  next server, and a response that continues after the deadline; no growth of
  `gc_live`, `fd`, `timers`, `active`.
- Perf: the template `test/soak/nginx.first_byte.conf` (a directive in a
  template of `BASE_TEMPLATES` would turn its scenarios to `ERROR`) with a
  location that uses the directive (`first_byte_2k`, `first_byte_stream_50`)
  and one that does not (`peer_hook_2k`, `peer_hook_stream_50`), the plain
  proxies of `nginx.agent.conf` in that configuration. The base with the same
  template without the directive, against `peer_hook_2k` and
  `peer_hook_stream_50` of the head, must show no `WARN` (section 8 of the
  plan). Those values and the cost of the directive for one request are in
  [docs/test/README.md](../../test/README.md#first-byte-deadline-scenarios-in-the-comparison).

## 7. Documentation

`docs/directives/`, `docs/guides/agent-proxy.md` and `docs/guides/mcp-gateway.md`
with their Japanese pages, `docs/releases/v3.0.0.md` and `.ja.md` (New
features), the plan rows of the peer hook and the first-byte deadline,
[the ledger](../edge-control.md#use-cases-and-the-features-they-need) (the status
of `llm-api-fallback` changes only with the recipe that uses it),
`docs/test/README.md` (ports, perf and soak scenarios) with its Japanese page,
and `docs/HANDOFF.md`.

## 8. What was not chosen

- Changing `read_timeout` of a copy of the location's upstream configuration
  for each request: `keepalive ... local` compares the address of that
  configuration with the one a cached connection was saved with, so a copy
  stops the reuse of connections.
- A timer that nginx's own read timer would replace: nginx arms the read timer
  when the request has been sent, and not again before the header, so its
  value is the same for the whole wait and cannot bound the header apart from
  the body.
- Deleting the timer when the header arrives through the peer's `notify`
  function (`NGX_HTTP_UPSTREAM_NOTIFY_HEADER`): versions of nginx before it do
  not call it in HTTP upstreams (section 5), and it would cost a call for each
  response in the place of one event for a response that outlasts the deadline.
- A phase handler that registers the deadline: the upstream of a request does
  not exist before the content handler runs.
- Giving up a server that does not take a request body that nginx passes on as
  the client sends it, by not starting the time again when
  `u->request_body_blocked` is set at its end. The flag says what nginx waits
  for at that moment; the client may have been what was slow for nearly all of
  the time, and the server would be given up for it. To know that the server
  took nothing for a whole time, the hook would have to keep how much was sent
  at the last end. nginx measures that wait already: it sets the timer of
  `proxy_send_timeout` when a write is blocked or the socket is not ready, and
  removes it while it waits for the client (`ngx_http_upstream_send_request`,
  the same in both versions).
- Deciding about the warning by the location that made the upstream. The log
  phase has the location in which the request ended. Neither the request nor
  `ngx_http_upstream_t` keeps an earlier one: `u->conf` points into the
  configuration of the module that made the upstream, from which nothing leads
  to the configuration of ngx_mruby in the same location. A handler of an
  earlier phase that keeps the location would run for every request of a
  configuration with the directive, and a table of the values that `u->conf`
  can have would need to know where each module keeps its upstream settings.
- Dropping the warning for an address that nginx resolves at request time, or
  refusing such a configuration: whether a `proxy_pass` with a variable names
  an `upstream {}` block is known only when the request runs.

## 9. Sources

- nginx 1.31.8 and 1.30.6: `src/http/ngx_http_upstream.c`
  (`ngx_http_upstream_init_request`, `ngx_http_upstream_connect`,
  `ngx_http_upstream_process_header`, `ngx_http_upstream_next`,
  `ngx_http_upstream_ssl_handshake`),
  `src/http/modules/ngx_http_upstream_keepalive_module.c`,
  `src/http/modules/ngx_http_upstream_sticky_module.c`,
  `src/event/ngx_event_openssl.c` (`ngx_ssl_handshake_handler`)
- https://nginx.org/en/docs/http/ngx_http_proxy_module.html
- https://github.com/openresty/lua-resty-core/blob/master/lib/ngx/balancer.md,
  and `ngx_http_lua_ffi_balancer_set_timeouts` in
  https://github.com/openresty/lua-nginx-module/blob/master/src/ngx_http_lua_balancer.c
- https://www.envoyproxy.io/docs/envoy/latest/faq/configuration/timeouts and
  `RetryPolicy` in
  https://www.envoyproxy.io/docs/envoy/latest/api-v3/config/route/v3/route_components.proto

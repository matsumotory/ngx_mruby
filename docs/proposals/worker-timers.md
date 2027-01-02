# Worker timers, waits in them, and Redis as an upstream

Status: designed, and nothing of it is built. This is the design of part (d) of
step 7 of section 6 of [the v3 plan](v3-plan.md#6-order-of-work). It rests on
reading the code of `next` and of nginx 1.30.9 and 1.31.11. "Not verified" marks
what no run has shown yet, with the case of section 8 that will show it.

Next step: the budget periods of the reference proxy follow the clock (sections 6
and 9), the one step that waits for nothing. It touches the example with its
README, the guides `agent-proxy` and `proxy-examples` in both languages,
`site/scripts/lib/proxy-examples.mjs`, and an expectation in
`test/t/cases/agent_reference.rb`, which needs the approval that "Writing tests"
in [AGENTS.md](../../AGENTS.md) asks for. The requests of
`test/t/cases/_agent_reference.rb` that use a budget up have to fall into one
period, or the test fails at the turn of an hour; `mcp_wait_for_window` in
`test/t/cases/mcp_gateway.rb` does this for the limits of MCP.

Waits for: the release of v3.0.0 and
[the promotion of v3](../DEVELOPMENT.md#promoting-v3-to-master), after which
`next` is the development branch of v3.1. The code adds directives and methods,
and changes how handlers resume and how a worker exits. Merged earlier, it would
put into v3.0.0 a surface that no release candidate had, and v3.0.0 needs none of
it.

## 1. Purpose and decision

A server sends what its Ruby handlers record, and counts budgets together with
other hosts, from Ruby code that runs at an interval in each worker and calls
other services without blocking the worker. A log handler cannot do it, because
`Nginx::Async` raises there.

The base is a timer in each worker whose code waits as a handler does, with
`Nginx::Async.sleep` and `Nginx::Async::HTTP.sub_request`. Redis comes as an
nginx upstream protocol, on the same wait. There is no general socket API for
Ruby.

| Use | What covers it |
|---|---|
| [Telemetry](edge-control.md#log-handler-telemetry) and [trajectories](edge-control.md#mcp-trajectory-logging) | a timer that posts batches with `sub_request` |
| Keys, prices, deny lists and certificates, read ahead of their use | a timer that gets them with `sub_request` |
| Budgets over several hosts | a timer, and `sub_request` between the hosts |
| [Semantic cache](edge-control.md#semantic-cache), [lookup of a bot](edge-control.md#ai-crawler-and-bot-control) | `sub_request` in a handler, which exists |
| Limits and values in Redis ([#162](https://github.com/matsumotory/ngx_mruby/issues/162), [#505](https://github.com/matsumotory/ngx_mruby/issues/505)) | `mruby_redis_pass` (section 7) |

Why no socket API comes first:

- Every recorded use speaks HTTP or can use Redis.
- Each wait stays a request with a pool, a record and one cleanup. A socket of a
  script needs its own owner, pool, resolver context and TLS state in an
  `mrb_state` that all requests share.
- nginx has the client already: names, TLS, timeouts, kept connections and load
  balancing are those of `proxy_pass` and `upstream`. The TCP cosocket of
  lua-nginx-module has 7,429 lines of C and the HTTP client of njs 5,110; nginx's
  memcached module, a request and reply protocol on `ngx_http_upstream`, has 740.
- A script names a location and not a host, so the configuration decides which
  addresses can be reached.

The cost is that nobody can write a client of another protocol in Ruby, as in
OpenResty. A general socket API is looked at again when a use in
[the ledger](edge-control.md#use-cases-and-the-features-they-need) names a
protocol that is neither HTTP nor that of Redis, and that cannot be put behind an
HTTP service.

Not taken either: timers that Ruby creates, as `ngx.timer.at`, because one can be
made for each request and they pile up when a service is slow; mruby-task, which
has its own main loop, redefines `Kernel#sleep` and is not to be mixed with the
fibers in which every handler runs; hiredis with an event adapter, which ties the
C code to a gem that a build can leave out; and ending a run that is still active
at the next tick, as `js_periodic` of njs does, which would lose every batch to a
slow collector. The stream module has no HTTP client and no use that asks for a
timer, and the v2 line takes no new features.

## 2. The interface

```nginx
http {
    mruby_shared_dict prices 1m;
    upstream collector { server 192.0.2.10:4318; keepalive 2; }
    server {
        listen 127.0.0.1:8080;
        mruby_worker_timer      60s /etc/nginx/refresh_prices.rb;
        mruby_worker_timer_code 5s  'Telemetry.send_batches' final;
        location = /_logs {
            internal;
            proxy_pass http://collector/v1/logs;
            proxy_connect_timeout 1s;
            proxy_read_timeout 5s;
            proxy_ignore_headers X-Accel-Redirect;
            subrequest_output_buffer_size 64k;
        }
    }
}
```

- `mruby_worker_timer INTERVAL FILE [final];` and
  `mruby_worker_timer_code INTERVAL CODE [final];` stand in `server`, any number
  of times. The server decides which locations `sub_request` finds and which
  `error_log` is used.
- INTERVAL is an nginx time above 0. nginx compiles the code when it reads the
  configuration, so `nginx -t` finds a syntax error and a reload takes a changed
  file.
- The first run comes right after the start of the worker, and the next one an
  interval after the last one ended. A timer never has two runs at once in a
  worker.
- It runs in every worker. Work for one worker of the host begins with
  `return unless Nginx::SharedDict["prices"].add("turn", 1, 50)`, which also holds
  across a reload.
- An exception is logged once at the level `error`, with the file and the line of
  the directive, and the timer goes on.
- `Nginx::SharedDict`, `Nginx.log`, `JSON` and `Digest` work. The methods of a
  request (`Nginx::Request`, `Nginx::Var`, `Nginx.rputs`) raise, with today's
  message `this method can only be used while processing a request`. So do
  `Nginx::Async.sleep` and `sub_request` until the step that adds the waits.

Log handlers and output filters still cannot wait; they leave their data for a
timer.

## 3. Who owns what

| Thing | Owner | Freed by |
|---|---|---|
| The timers and their settings | the configuration pool | the cleanup of the main configuration, which deletes the events before `mrb_close` |
| The compiled code | a slot of the GC root holder | `mrb_close` |
| A run, before the waits are built | the C stack and the GC arena | the end of the call |
| A run, with the waits | a connection and a request, each with its pool | the end of the run |
| The fiber of a run | the record in the request pool, with one slot while it waits | the end of the fiber, or the cleanup of the request |
| The connection to a service | nginx's upstream, then its pool of kept connections | nginx |
| The events of a queue | Ruby objects in the worker's `mrb_state` | the script, within its bound |

With the waits, every run has a connection and a request, also one that only
reads the dictionary, because nobody knows at its start whether the code will
wait. It takes one of `worker_connections` and two descriptors. A worker without
a free connection skips the run, with nginx's line in the log.

### 3.1 The timer

- `ngx_http_mruby_init_worker` arms the timers after the `mruby_init_worker`
  code, and only when `ngx_process` is `NGX_PROCESS_WORKER` or
  `NGX_PROCESS_SINGLE`: nginx calls the same hook in the cache manager.
- The event is `cancelable`, so a pending timer keeps no old worker alive.
- The handler does nothing when `ngx_exiting` or `ngx_terminate` is set, or when
  the cycle of the timer is no longer `ngx_cycle`: with `master_process off`, a
  reload makes a new cycle without starting a worker, and the timers end. The
  reference says so.
- A run pushes an execution context of a new kind, "a worker timer", and runs the
  code in a fiber with `ngx_mrb_fiber_resume`, which logs and clears an exception
  and keeps `$~` and `$?` apart.

### 3.2 A run that waits: a request without a client

To nginx, a run is the request of a client on a UNIX-domain socket that sends
nothing more and does not leave. Neither njs nor lua-nginx-module makes
subrequests from a timer, so there is no precedent: all of this section is not
verified until W1 to W17 pass.

The start of a run:

1. A nonblocking `socketpair`. One end is the descriptor of a connection from
   `ngx_get_connection`; a cleanup of the connection pool closes the other, which
   stays unread. With a real descriptor, the event methods, nginx's check for a
   client that left and `ngx_close_connection` work as they are.
2. The connection gets a pool, `sockaddr` and `local_sockaddr` of `AF_UNIX`, the
   `addr_text` `unix:`, an empty header buffer, and an `ngx_http_connection_t`
   with the `conf_ctx` of the server. `ip_hash` and `$binary_remote_addr` read the
   address without a check for NULL. It also gets what `ngx_event_accept` gives a
   UNIX-domain connection: a log of its own, set on the connection, its pool and
   both events; `write->ready`; the I/O functions; both address lengths;
   `tcp_nopush` and `tcp_nodelay` disabled; the number and the start time.
3. The `data` of its log is an `ngx_http_log_ctx_t`, to which nginx writes the
   current request. The handler of the log is ours and names the directive:
   `ngx_http_log_error` reads `c->listening`, which a run does not have.
4. `ngx_http_create_request` leaves two things empty that a subrequest meets.
   `write_event_handler` becomes `ngx_http_request_empty_handler` until the first
   wait: `ngx_http_upstream_init` registers the write event of the client, whose
   socket is writable, and nginx would call a NULL pointer. `headers_in.headers`
   is set up with `ngx_list_init`: a subrequest copies the list, and a handler of
   its location can add a header.
5. `logged` is set, so a run has no access log line and runs no log handler.
   `ngx_stat_active` is counted up, because `ngx_http_close_connection` counts it
   down: `stub_status` shows a run that waits as an active connection, and the
   reference says so. What the creation added to `reading` and `requests` is
   taken back, so that these count clients.
6. The fiber starts. After this first stretch, whether the code waits, has
   returned or has raised, the start calls `ngx_http_run_posted_requests`: the
   timer runs outside nginx's request handler, and nothing else would start a
   subrequest that the code posted (W11). When the code has ended, this comes after
   "The end" below, because the subrequest can finish at once.

**Events.** The read and write handler of the connection follows
`ngx_http_request_handler`, which is static: it sets the request of the log,
handles `c->close`, clears `delayed` and `timedout` of an event that has timed
out, calls the event handler of the request, and runs the posted requests. If
`delayed` stayed set, a subrequest that `limit_req` delays would never go on. For
`c->close`, it ends the main request with `NGX_ERROR` and without the
`post_action` of the server. An answer that is too large would bring the
subrequest there too, since its location inherits `post_action`: the post handler
of a run's subrequest sets `post_action` to 1 and `uri_changes` to 0 on it when
`rc` is `NGX_ERROR`, 408 or 499 or `c->error` is set. After each special response (a 502 or a 504),
`ngx_http_finalize_request` puts nginx's own handler on the connection, so a run
works with either.

**Where the methods work.** The methods that wait get a mask of their own in
`src/common/ngx_mruby_exec.h`: the handlers that can wait today, and the timer.
Four places take it: `ngx_mrb_async_request`, `ngx_mrb_async_http_exec`,
`last_response`, and `__abandon_wait`, which would otherwise leave a subrequest
whose `Fiber.yield` raised. `ngx_mrb_handler_can_wait` returns 1 for the new kind.
The kind stays out of `NGX_MRB_EXEC_HTTP_REQUEST` and `NGX_MRB_EXEC_HTTP_PHASES`,
or `Nginx::Request`, `Nginx::Var` and `Nginx.rputs` would work on a request that
no client sent. `ngx_mrb_exec_raise` chooses its text by whether the mask holds
only kinds of a request, so it has to keep today's text for a call outside one.

**The resume.** `ngx_http_mrb_resume` gets a branch for a timer, beside that of
`mruby_set`. The latter is a precedent for a sleep only, because `sub_request`
raises in `mruby_set`: the resume after a subrequest, outside a phase checker, is
new. Where another kind answers a failure with 500, the run ends. So does, at the
start and at each resume, a fiber that yields while neither `async_sleep_pending`
nor `sub_response_more` is set, because nothing would wake it: one line goes to
the log at the level `error`, the fiber is released, and the next tick is armed.

**The end.** The write event handler becomes the empty one again, `c->read->eof`
is set, and `ngx_http_close_request` drops the reference of the run. A subrequest
that the code left behind keeps the request until it ends; nginx then reaches
`ngx_http_finalize_connection`, where `eof` keeps it from lingering. One cleanup
of the request marks the timer as not running and arms its next tick, also when
nginx terminates the request.

### 3.3 What ends a run

| Event | What happens |
|---|---|
| The service is slow or gone | `sub_request` returns 504 or 502, by the timeouts of the location |
| The answer is above `subrequest_output_buffer_size` | nginx terminates the run: the code after the call does not run, and the next run comes after the interval |
| An exception, or a `Fiber.yield` of the code itself | it is logged, and the next run comes after the interval, also before the waits are built |
| A reload or SIGQUIT | no new run starts; the worker waits for an active one, whose timers are not cancelable |
| `worker_shutdown_timeout` | the run is terminated, and the code after the wait does not run |
| SIGTERM, and SIGQUIT with `master_process off` | the process exits at once |
| A crash | what the worker had in memory is lost; the new worker starts its timers |

A service that does not answer keeps an old worker until the timeouts of its
location. The guides set them, and name `worker_shutdown_timeout` as the last
bound.

### 3.4 `final`: a last run before the worker exits

The code of `mruby_exit_worker` runs after the event loop has ended, so it cannot
wait for the network. With `final`:

1. The worker holds one connection with `idle` set, whose descriptor nginx never
   polls. nginx calls the read handler of each idle connection at the start of a
   graceful shutdown. This one closes the connection and arms a timer of 200 ms
   that is not cancelable.
2. When it fires and `ngx_event_no_timers_left()` finds nothing else, every
   request has ended, its log handler included, and each `final` timer runs once
   more. Otherwise, the timer of 200 ms is armed again. The worker exits when the
   last runs have ended.
3. nginx applies `worker_shutdown_timeout` once, to the connections that are open
   then, so a run that started later would have no bound. The handler of the first
   step notes the time, and no last run starts after the timeout (F5, not
   verified).

Such a worker holds one more connection, and exits up to 200 ms later, plus its
last runs. Other workers change nothing. With `master_process off`, nginx has no
graceful shutdown, so the connection is not made and `final` has no effect; the
reference says so.

## 4. Limits, and what waits

| Limit | Default | Set by |
|---|---|---|
| Runs of a timer at once in a worker | 1 | fixed |
| Time of a call | 60 s to connect, send and read; 1 s and 5 s in the guides | `proxy_*_timeout` |
| Size of an answer | one memory page; each location of the guides sets it | `subrequest_output_buffer_size` |
| Kept connections | 32 per `upstream` block and worker, none without a block | `keepalive` |
| Queue of the guide | 1,000 events and 1 MiB per worker, 100 events per POST | constants of the sample |
| A Redis call | 1 s each to connect, send and read; replies nested 8 deep | `mruby_redis_*_timeout`; fixed |

Only `Nginx::Async.sleep`, `sub_request` and the calls of `Nginx::Async::Redis`
give up the worker. A file, `sleep` of mruby-sleep, mruby-redis or a long loop
holds it, as in a handler. A name in `proxy_pass` is resolved while nginx reads
the configuration; one whose address changes needs `resolver`, which does not
block.

A value of a client can choose a destination only where the operator writes a
variable into `proxy_pass`. The guides say not to, and check the certificate of a
service with `proxy_ssl_verify`.

## 5. The queue of the telemetry guide

Other code of the worker runs while a run waits, and adds to the same queue. No
lock is needed, because a timer has one run at a time.

- The log handler adds an event, or counts it as dropped when the bound is
  reached. The bound covers the queue and the batch in flight, so a batch that
  comes back has room.
- The timer takes a batch out of the queue before the call, and keeps it as in
  flight until its answer comes. After a 200 it is done, and the number in
  `partialSuccess.rejectedLogRecords` of the answer, a String or an Integer, is
  added to the dropped events. After a 408, 429, 502,
  503 or 504 it goes back to the front of the queue, and the next run tries
  again. After any other status it is counted as dropped.
- A run that raised in the call, or that nginx terminated, leaves a batch in
  flight without an answer. The next run counts it as unknown and does not send it
  again: the collector may have taken it, and an answer that is always too large
  would send the same events forever.
- The two counts go out as attributes of the next batch, and at most once per run
  to the log. Code of `mruby_exit_worker` logs how many events the worker still
  has at SIGTERM or after `worker_shutdown_timeout` (E8, not verified). Only a
  crash loses events without a count.
- The export is not exactly-once: after a 504 or a lost answer, events arrive
  twice. It is not for audits.
- An event has the method, the tool, the model, the outcome, the duration, the
  token counts and `$request_id`, and no arguments, prompt or credential. A batch
  is the JSON of OTLP logs.

## 6. Budgets over several hosts

- **The period follows the clock**, `Time.now.to_i / BUDGET_PERIOD`, and is the
  same on every host. Today it starts at the first charge. A client can then use
  up to two budgets around the change of a period, and `retry-after` gives the
  time that is left instead of the whole period.
- **Each host has a random id** in its shared dictionary, and a total for each
  client and period that only grows. A host that loses its dictionary takes a new
  id, and gets its old totals back from the others.
- **A timer exchanges the totals.** In one worker per host, it asks each other
  host for all totals that it knows, and keeps the larger value of each entry, so
  the order and the repetition of answers do not matter. It writes one sum per
  client of the other hosts, which the access handler reads beside the counter of
  its own host. No request waits for another host.
- `GET /_usage` serves them on a listener that only the other hosts reach, with
  client ids and no keys.

**The size of the exchange.** A row is a client id, a host id and two totals, at
most 80 bytes with client ids of up to 24 characters. An answer is a page of at
most 256 rows, 20 KiB, and the location of the caller sets
`subrequest_output_buffer_size 32k`. Without pages, one more client would at some
point end every run, and the hosts would count apart. Both sides read the entries
by name, from the client ids of `tables.rb` and at most 16 host ids of the period:
`Nginx::SharedDict#keys` returns 1,024 keys by default, in no order, and its
worker serves nobody while it walks the zone.

With N hosts, C clients and H host ids, which are N and the restarts within the
period that lost the dictionary, a pass of one host makes
`(N - 1) * ceil(C * H / 256)` calls, and a period has `2 * C * (H + 1)` entries of
256 bytes. Two periods overlap, so the zone needs `1 KiB * C * (H + 1)`. With
room for two restarts, the 1 MiB of the example holds about 180 clients on two
hosts, and 1,000 clients on three hosts need 6 MiB and 40 calls per pass. This is
calculated and not measured (B7). Above 16 ids, the exchange takes no further one
and logs one line at the level `error` per pass.

**How far a budget can be exceeded**: by what the other hosts charge within an
interval and a pass, and by the requests in flight, as on one host. A host that
cannot be reached counts with its last known totals, with one line at the level
`warn`, and the excess grows until it is back. What is charged under an id that a
host left out does not count there until the period ends; hosts can leave out
different ones, by the order in which they meet them.

## 7. Redis as an upstream

```nginx
upstream redis { server 192.0.2.20:6379; keepalive 16; }
location = /_redis {
    internal;
    mruby_redis_pass redis;
    mruby_redis_auth gateway /etc/nginx/redis.password;
    mruby_redis_db 0;
    subrequest_output_buffer_size 128k;
}
```

```ruby
redis = Nginx::Async::Redis.new("/_redis")
redis.call("GET", "state")                        # => "open" or nil
count, _ = redis.pipeline([["INCR", key], ["EXPIRE", key, 60]])
```

- `mruby_redis_pass` is a content handler on `ngx_http_upstream`, in the shape of
  nginx's memcached module. It answers only the subrequests of
  `Nginx::Async::Redis`; a client gets 403, also without `internal`.
- The commands are arrays of bulk strings with their lengths, so no value can add
  a command. An argument that is no String, Symbol, Integer or Float raises
  `TypeError` before something is sent.
- `call` raises `CommandError` for an error reply, and `pipeline` returns it as an
  element. Both raise `ConnectionError` for a failed connection, a timeout, and a
  reply that is broken or too large.
- The subrequest is a POST, so nginx sends a pipeline that went out to no second
  server, and no directive changes that: a command could run twice.
- It works where `sub_request` works, and in a timer. `mruby-redis` stays in the
  default build, and the guide says which of the two blocks.

**The state of a kept connection.** nginx finds a kept connection by the address
of the peer, and with `keepalive N local` also by the location. It knows nothing
of its user, its database or a transaction, so the module keeps them the same for
every caller of a pool:

- The user and the database belong to the location and not to the Ruby object; the
  database is 0 by default. `nginx -t` refuses two locations that name one
  `upstream` block with another user or database.
- On a new connection, `AUTH` and `SELECT` go out first, and the commands only
  after both were accepted. In one pipeline, Redis would run the commands after a
  refused `AUTH` as its default user, and after a refused `SELECT` in another
  database. nginx's gRPC module is the model: its output filter holds the rest of
  a request back (`NGX_AGAIN`) until `process_header` has read an answer and posts
  the write event. This is not verified for Redis (R5).
- The methods refuse the commands that leave a state behind, with `ArgumentError`
  and before something is sent: `AUTH`, `HELLO`, `SELECT`, `RESET`, `QUIT`,
  `MULTI`, `WATCH`, `CLIENT`, `MONITOR`, `SCRIPT DEBUG`, and those that subscribe, replicate or
  belong to a cluster. `EVAL` does what a transaction would. The list goes by
  name, in upper or lower case, as a String or a Symbol, so a command that the server renamed passes it, and the guide says so.
- The connection is kept only when the last reply ended exactly at the last byte
  that was received.

**The size of a reply.** The module reads the whole reply before it sends the
header of the subrequest, into a buffer of `subrequest_output_buffer_size`, with a
reader that can stop and go on at any byte. A reply that is larger, or not RESP2,
then ends the subrequest with 502 before it reaches nginx's postpone filter, which
would terminate the request. After the header, the status is fixed, and a reply
that stops halfway would look complete (R7 and R8, not verified).

RESP3, publish and subscribe, transactions and Redis Cluster are left out: they
need a connection that belongs to one caller for longer than a pipeline, or a
choice of the server by key.

## 8. Cases

The timers run in an nginx of their own (`test/t/cases/_private_nginx.rb`,
`test/t/cases/_workers.rb`), never in the shared one of `test.sh`, whose counters
other cases compare. Every service is a stand-in of the tests. The limits of time
are those of the helpers, and a case tells right from wrong by a cause: under a
sanitizer, the exit of nginx can take more than 15 seconds on a busy machine.

| Case | What it shows |
|---|---|
| T1 to T4 | Each worker runs while requests are answered; code that raises gives one line per run; with an interval of one hour, a reload ends the old workers |
| T5 to T8 | What `nginx -t` refuses; no run in the cache manager; the calls of section 2 that raise; the end of the timers at a reload of a single process |
| W1, W2 | The service gets the method, the headers and the body; 504 and 502 come back, and the next run comes |
| W3 to W5 | During a wait, requests are answered, the timer has one run, new events stay in the queue, and `$1` of the run survives |
| W6 | A reload during a wait: the old worker gets the answer and ends. With `worker_shutdown_timeout`, the marker after the wait is missing, and a `post_action` of the server does not run |
| W7 | `ip_hash`, `$binary_remote_addr` in a header, a `limit_req` that delays, and `proxy_buffering off`. Access rules prove nothing: nginx skips them in a subrequest |
| W8 | After 100 runs, `stub_status` has the same active connections and no run in `requests` |
| W9, W10 | TLS with a checked certificate, and 502 for a wrong name; no free connection, and a run once one is free |
| W11 | A `sub_request` in a block of a method written in C raises `FiberError`; a real `proxy_pass` gets the request, and the next run starts after it has ended |
| W12 | Two timers wait at once, and each gets its own answer |
| W13 | W11 under `lingering_close always` and `lingering_timeout 1h`, the only way to `ngx_http_finalize_connection`: it fails without `eof` |
| W14 | A handler of the service's location sets a request header, after a `sub_request` without options |
| W15, W16 | An answer that is too large ends the run without the `post_action` of the server, and the next one comes; a second `sub_request` after a 502 |
| W17 | The code calls `Fiber.yield` itself, at its start and after a sleep: one line, and the next run comes. The step without waits has the first half |
| F1 to F6 | Events from before and after a reload arrive, each `final` timer runs once more, a worker without one exits as before (F4), and no last run starts after `worker_shutdown_timeout` (F5) or at SIGTERM |
| E1 to E7 | 250 requests give 250 events in three POSTs; no client waits for the collector; a 503 repeats the batch; the queue stays at its bound; a 400 is counted; no secret is in a POST; a reload loses nothing |
| E8, E9 | A batch without an answer is counted as unknown, or logged at the exit; a 200 with rejected records is counted |
| B1 to B6 | Two hosts exhaust one budget; an answer that comes twice; a host that restarts; a host that is down; a new period; another address gets no totals |
| B7 | More than 1,024 entries and more than one page arrive whole, which fails with `keys` or without pages; a 17th host id gives the line and is left out |
| R1 to R4 | No value, an empty one, and 64 KiB with CR, LF and NUL; an error in a pipeline; replies cut at every byte; 100 calls over one connection |
| R5 | After a refused `AUTH` or `SELECT`, the stand-in ran no command |
| R6 to R8 | One byte too many, no answer, half an answer, and a reply that is too deep or too large: the code goes on |
| R9 to R12 | 403 for a client; a value with a command in it; a timer and a handler at once; two locations with another user or database on one pool, and each refused command, also in lower and mixed case and in a pipeline |

**The time in CI.** No job is added: the cases run in the suite, locally and in
each cell. With some 20 starts of nginx, the estimate is one minute in a cell, and
three to five under valgrind. Each pull request gives the minutes that it
measured, and puts cases under one nginx when the run would take longer than the
fifteen minutes of [AGENTS.md](../../AGENTS.md).

**Performance and soak.** A request runs no new code until a timer, a queue or
Redis is used. The waits add a comparison to the resume, which `sleep`,
`sub_request` and `sub_request_post` measure. New scenarios are `log_event_push`
and `redis_pipeline`. The soak `worker_timer` has one run for each request, with
every counter, the descriptors and the active connections equal in each sample.

## 9. Order

Each step is a pull request that works without those after it, with its
reference, its guide and the release notes in both languages.

| Step | Needs | What it proves |
|---|---|---|
| The budget periods of the reference proxy follow the clock | nothing | B5 on one host, and the time that is left in `retry-after` |
| `mruby_redis_pass` and `Nginx::Async::Redis` | the promotion | R1 to R12 but R11, and the same calls against a real Redis server |
| TLS to Redis, with the certificate checked by default | Redis | For a wrong name or an unknown issuer, the server gets no command |
| `mruby_worker_timer` | the promotion | T1 to T8 and the first half of W17; useful alone, to read a file again or to write counters out |
| Waits in a timer | the timers | W1 to W17. If they cannot pass, the way out is a small HTTP client in C, and the timers stay. With Redis built, R11 |
| `final` | the waits | F1 to F6 |
| The guide that sends events to a collector | the waits, `final` | E1 to E9 |
| Budgets that hosts exchange | the waits, the clock periods | B1 to B7 |

Redis comes first after the promotion, because it is the one capability that
users have asked for ([#162](https://github.com/matsumotory/ngx_mruby/issues/162),
[#505](https://github.com/matsumotory/ngx_mruby/issues/505)), and it needs only the
wait that handlers have today. The timers come beside it, in the order of the
table, and neither waits for the other: of the two, the later one brings R11, a
timer and a handler that use Redis at once.

## 10. Sources

Read on 2027-01-02: nginx 1.30.9 and 1.31.11, whose functions that create,
finalize, terminate and close a request, `ngx_http_subrequest`, and the keepalive
and the postpone module are the same;
[`js_periodic` of njs](https://nginx.org/en/docs/http/ngx_http_js_module.html);
[lua-nginx-module](https://github.com/openresty/lua-nginx-module) at `95ef1f5e`,
whose README says that the subrequest API is disabled in a timer;
[redis2-nginx-module](https://github.com/openresty/redis2-nginx-module), a working
precedent of Redis as an nginx upstream;
[the protocol of Redis](https://redis.io/docs/latest/develop/reference/protocol-spec/);
and [OTLP/HTTP](https://opentelemetry.io/docs/specs/otlp/), for the statuses after
which a client may send again.

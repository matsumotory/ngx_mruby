# Developing ngx_mruby

Development procedures for human contributors and coding agents.

Before you change the C module (`src/`), the gems in `mrbgems/` or the
build, read [Design principles](../AGENTS.md#design-principles) in
AGENTS.md: the principles (one `mrb_state` per worker, no blocking, keep
the existing performance and measure it) and how they are applied,
including which changes are measured and how.

## Continuing shared work

[AGENTS.md](../AGENTS.md#session-handoff) defines the shared handoff rules.
The current queue is [HANDOFF.md](https://github.com/matsumotory/ngx_mruby/blob/next/docs/HANDOFF.md) on `next`; the active PR holds
the detailed evidence. Claude's and Codex's private memories are optional
context, not prerequisites for continuing work.

1. Read AGENTS, the relevant plan, code and tests, then HANDOFF and the PR's
   latest body, review comments and CI results. Fetch `origin` and verify
   the recorded base and head; a dated snapshot is not a live branch tip.
   Search open PRs and all topic branches, including `claude/*` and
   `codex/*`, before starting a queue item.
   For site, navigation or user-facing documentation work, read
   [Site design acceptance](../site/DESIGN.md#site-design-acceptance) before
   editing. Follow its complete reader journey, including generated v2 entry
   pages when affected; a homepage-only screenshot is not sufficient.
2. Inspect `git worktree list`, the intended worktree's branch and
   `git status --short`. Reuse the existing task worktree when possible.
   Confirm that its previous writer and local build/preview processes have
   stopped before continuing it; external CI may continue and should be
   inspected rather than restarted. Preserve uncommitted work. If another
   task needs a worktree, create its own `<tool>/<topic>` branch from the
   appropriate base under the branch rules in AGENTS. Do not reset a shared
   checkout to make its files match a handoff.
3. Before continuing an existing PR, read its latest checkpoint (step 4)
   and confirm that the work stopped at the branch's current head; a head
   that has moved since means that the work goes on, so do not push to
   it. Before pushing to the branch of an existing PR, fetch it, and push
   without force, so that the push fails instead of overwriting commits
   pushed since. For new work, open a PR as a draft once the scoped changes are
   reviewable, and mark it ready for review when the work and its local
   checks are done ("Branches and pull requests" in AGENTS: a draft runs no
   CI, ready starts it, and ready is not approval).
   Keep its template sections current as the head or evidence changes;
   update the queue through HANDOFF as AGENTS requires. Use commit messages
   to preserve the problem, reasoning, relevant tradeoffs, the ways that
   were tried and dropped, and validation, with explicit limits when
   something was not tested. "Branches and pull requests" in AGENTS says
   what one PR and one commit hold, and that a correction is a new commit,
   also before the push.
4. Before work on a PR stops, put a dated checkpoint in that PR:
   **scope and decisions** (link the accepted decision, distinguish open
   questions); **state** (branch, head/base, that the work stopped at that
   head, draft or ready and why, whether a CI run of the head exists, stage
   and remaining diff);
   **evidence** (commands, environment/nginx version, tested commits,
   results and run/review links); **unfinished work** (not run, in progress,
   failed, denied or uncertain outcomes); **next step** (the concrete action
   and its prerequisite). If there is no
   PR yet, record the public scope and next step in HANDOFF via the normal
   documentation PR; preserve unfinished files locally without publishing
   raw scratch data. A successor must not assume unpushed work is available
   on another machine.
5. Keep temporary logs, screenshots, PR drafts and personal references
   outside the repository or in narrowly ignored directories. Before each
   commit inspect `git status --short --untracked-files=all`,
   `git check-ignore -v <generated-path>`, `git ls-files <generated-path>`,
   and `git diff --cached --name-status` / `git diff --cached`. Source,
   tests and public documentation must remain visible; never hide a broad
   directory merely to make status clean. Run the added-file check in
   [Files that do not belong in the repository](test/README.md#files-that-do-not-belong-in-the-repository)
   and review public text for private material. Public and private work
   records state intent, rationale, constraints and decisions without
   conversation quotations or attribution as justification. Public records
   omit private conversations, message identifiers and personal environment
   details. Keep adopted decisions distinct from proposals.
6. On resumption, check running CI and any operation with an uncertain
   outcome before retrying. Follow AGENTS for builds, test-port isolation,
   independent review and merge gates; a checkpoint does not waive them.
   Use the harness of the checked-out branch: do not assume the port-offset
   support on `next` exists on v2.
   On macOS, use a Linux container for the Linux suite, sanitizer, valgrind
   and callgrind evidence, with the docker forms of
   [docs/test/README.md](test/README.md) and of "Before a tag" in AGENTS.md.
   They build against the OpenSSL of Ubuntu 22.04, where the cells of
   [.github/workflows/test.yml](../.github/workflows/test.yml) build
   OpenSSL from source (3.5.10 on `next`, and 4.1.1 in one cell of its
   full matrix; 1.1.1w on v2), and on v2 they
   skip the auto-ssl case, which the cells run ("valgrind in CI" in
   [docs/test/README.md](test/README.md) of each branch). The root Dockerfile is a runtime
   image, not that test environment.

## Recommended development environment

Any Linux or macOS with the packages that [docs/install](install/README.md)
lists builds ngx_mruby. Its tests also need python3 3.10 or later with pip
for the HTTP/3 client ("HTTP/2 and HTTP/3" in
[docs/test/README.md](test/README.md)). A container of ubuntu:22.04 gives a
clean Linux, also on macOS:

```sh
cd ngx_mruby
docker run --rm -it -v "$PWD":/work -w /work ubuntu:22.04 bash
apt-get update
apt-get install -y build-essential rake ruby bison git wget \
    ca-certificates curl python3-pip zlib1g-dev libpcre3-dev libssl-dev
sh test.sh
```

### Format C source code

Run apply-clang-format script.

```sh
cd ngx_mruby
sh apply-clang-format
```

## Adding a directive with Ruby code

The directives whose Ruby code ngx_mruby keeps for later are the rows of a
table in the header of each module: `NGX_HTTP_MRUBY_CODE_TABLE` in
`src/http/ngx_http_mruby_module.h` and `NGX_STREAM_MRUBY_CODE_TABLE` in
`src/stream/ngx_stream_mruby_module.h`. Each row names the file directive
and the inline directive (the one whose name ends in `_code`) of one hook or
handler kind, and the contexts where nginx accepts them. The module makes
from the rows the command entries, and for an HTTP handler kind also its
fields in the location configuration (`code[kind][form]`), their create,
merge and cleanup, the phase handlers and their registration. A new
directive of such a kind is one row; its comment in the header says what
each kind of row (`HOOK`, `PHASE`, `FILTER`, `SESSION`) gives and makes.
Postconfiguration adds the phase handler of a kind and form, and the
output filters, only when a directive of the configuration uses them:
`ngx_http_mruby_handler_directive` records the use in `uses[kind][form]`
of the main configuration, and a directive outside the table that needs a
phase handler records it itself, as `mruby_add_handler on` does for the
file form of the content phase. A location without a filter directive of
a kind takes the filter handler of that kind, with its code, from the
level above it (`ngx_http_mruby_merge_loc_conf`).

Every directive with Ruby code sets its code with `ngx_mrb_code_set`
(`src/common/ngx_mruby_code.h`): it refuses a field that is already set
with `"NAME" directive is duplicated`, so a hook or handler kind takes one
directive in a context, and the file and the inline form that share a
field count as one. The directives that the tables do not cover are
written out in the module: the SSL handshake handler and
`mruby_server_context_handler_code` call the same function;
`mruby_set` and `mruby_set_code`, which a location may have many of, and
`mruby_stream_server_context_code`, which keeps no code, do not.

## How a handler waits: the record of its fiber

This section describes the code behind `Nginx::Async.sleep`,
`Nginx::Async::HTTP.sub_request` and `Nginx::Stream::Async.sleep`, for a
change to `src/common/ngx_mruby_fiber.c`, `src/http/ngx_http_mruby_async.c`,
`src/stream/ngx_stream_mruby_async.c` or the handlers that call them. What
a script sees is in [Waiting without blocking](concepts/async.md) and in
the reference of [Nginx::Async](class_and_method/README.md#nginxasync-class).

### The record

Each run of a handler runs its code in a new mruby fiber, and allocates a
record for it: from the request pool in HTTP (`ngx_http_mrb_fiber_t`; a
subrequest uses the pool of its main request), and from the connection
pool of the session in stream (`ngx_stream_mrb_fiber_t`). Both begin with
the part that does not depend on the protocol, `ngx_mrb_fiber_t` in
`src/common/ngx_mruby_fiber.h`: the fiber, the `mrb_state`, the slot of the
fiber in the GC root holder (`src/http/ngx_http_mruby_gc_roots.h`), the
slot of the `$~` and `$?` of the run while it waits (`run_vars`, see
[The last match and `$?`](#the-last-match-and-)), the state, and one timer
event, which each sleep arms again.

- The HTTP record also holds the handler kind, the data of the resume of
  a sleep, the entry of the posted request of the wake, the result that the
  code set, the local URI of `Nginx.redirect`, and the
  `Nginx::Async::HTTP::Response` that `sub_request` returned. The status,
  the headers and the body of the subrequest's response are in the module
  context of the parent request (`sub_response_*`).
- `ctx->fiber_proc` of the module context points at the record of the
  current run. `ctx->wait` (HTTP) and `ctx->sleeping` (stream) point at a
  record that waits for nginx to call its handler again.
- The `RProc` of the code is prepared once, when the code is compiled or
  loaded (`ngx_mrb_fiber_prepare_proc`), not on every run.
  `ngx_mrb_code_compile` and `ngx_mrb_code_reload` in
  `src/common/ngx_mruby_code.c` do it, and keep the `RProc` in a slot of
  the GC root holder for the life of the `mrb_state`. A reload of a
  handler file without `cache` puts the new `RProc` in the same slot; a
  fiber that still runs the previous one keeps it alive.

The states of a record:

- `RUNNING`: the fiber was created or resumed. It becomes `WAITING` when the
  fiber yields, `DONE` when it returns and `FAILED` when it raises.
- `WAITING`: the code armed a timer or posted a subrequest and yielded. It
  becomes `READY` when the timer fires or the subrequest ends, and
  `CANCELLED` when the owner ends.
- `READY`: the wake marked the record. It becomes `RUNNING` when the handler
  resumes the fiber, and `CANCELLED` when the owner ends.
- `DONE` and `FAILED`: the fiber ended, and its slot is freed. The record
  stays in this state until its pool is freed.
- `CANCELLED`: the owner hook ran while the record was `WAITING` or
  `READY`. The fiber is not resumed, so the rest of its code, an `ensure`
  clause included, does not run.

### Who owns what

- The request or the session owns the record, and the record owns its slot
  and its timer.
- At the first wait of a record, before the wait is armed, the code adds
  the owner hook (a request cleanup in HTTP, which nginx keeps on the main
  request; a connection pool cleanup in stream), allocates the entry of the
  posted request (HTTP), and takes the slot (`ngx_mrb_fiber_hold`). A
  failure raises in the Ruby code with nothing armed. A run that never
  waits takes no slot and adds no cleanup.
- The owner hook calls `ngx_mrb_fiber_cancel`: it deletes a pending timer,
  so that no timer fires on a freed pool, frees the slot and that of
  `run_vars` (in HTTP also the slot of the response of `sub_request`), and
  marks a `WAITING` or `READY` record `CANCELLED`.
- The slot is freed when the fiber ends, normally or with an exception, or
  by the owner hook, once. `run_vars` has a slot only while the record
  waits, and only when the run has a last match or a `$?`.

### The resume

`ngx_mrb_fiber_resume` starts or resumes the fiber, through
`mrb_protect_error` when another mruby call runs (`mrb->jmp` is set), and
returns whether the fiber waits, returned, or raised. It refuses a record
that is `DONE`, `FAILED` or `CANCELLED` without touching its fiber. When
the fiber raised, it logs the exception once, for its request or session,
and clears `mrb->exc` before it returns, because all requests of the worker
share the `mrb_state`. The callers push the execution context of the
request or session (`ngx_mrb_exec_t` of `src/common/ngx_mruby_exec.h`,
which `mrb->ud` of the state reaches) for the time the code runs, and put
back the previous one afterwards: in HTTP `ngx_mrb_run` and
`ngx_http_mrb_resume_set`, in stream
`ngx_stream_mruby_handler`. The protocol parts, `ngx_mrb_run_fiber` and
`ngx_stream_mrb_run_fiber`, set `ctx->fiber_proc`; in HTTP,
`ngx_mrb_run_fiber` also pushes a context with the handler kind and the
record of the fiber for the time the fiber runs, and passes the response of
a subrequest as the value of its `Fiber.yield`. The Ruby methods read the
context with `ngx_mrb_exec_require`, which raises where the method does not
work ("Where the methods work" in `docs/class_and_method/README.md`).

`mrb->ud` of the `mrb_state` of the http module and of the stream module
belongs to ngx_mruby: it points at the holder of the execution context for
the life of the state. An mrbgem that puts a pointer of its own in `mrb->ud`
cannot be added to the build. On v2 only the state of the stream module was
like that; the http module set `mrb->ud` only while the SSL handshake
handler or the server context code ran. The context of a push lives on the C
stack of the function that pushed it: `ngx_mrb_run` goes through
`ngx_mrb_exec_run` when it runs inside another mruby call, which puts the
context back also when an allocation fails there (the rule is in
`src/common/ngx_mruby_exec.h`). ngx_mruby runs no handler inside another
mruby call since `Nginx.redirect` with a local URI raises in `mruby_set`
handlers, log handlers and filters (section 2.9 of
[docs/proposals/archive/core-alpha1.md](proposals/archive/core-alpha1.md)).

### The last match and `$?`

`$~`, the variables that the compiler reads from it (`$1`, `$&` and the
like), `Regexp.last_match` and `$?` belong to one run of a handler, although
the gems keep one value of each for the `mrb_state`.
`src/common/ngx_mruby_run_vars.h` describes how ngx_mruby separates them:

- `$~` and `$?` are virtual global variables (`mrb_gv_define_virtual`). A
  match of mruby-onig-regexp writes only the instance variable of
  `Regexp.last_match`, and `$~` reads that one.
- A run that has to keep the values in another place, because it waits or
  because the script, a child process or `String#split` assigned one of
  them, gets an Array in a slot of the GC root holder. A run that uses none
  of the variables makes nothing.
- `ngx_mrb_fiber_resume` moves the slot to `run_vars` of the record when
  the fiber yields, puts it back before the fiber goes on, and drops the
  values when the fiber ends, before it logs the exception.
- Inside another mruby call (`mrb->jmp` is set), `ngx_mrb_exec_push` sets the
  values of the code of that call aside in the context, and
  `ngx_mrb_exec_pop` puts them back. Outside, both only change the context.

C code of `src/` that nginx calls runs Ruby code only through
`ngx_mrb_fiber_resume`, `ngx_mrb_toplevel_run` (the hooks, the server context
code and the SSL handshake handler) and `ngx_mrb_protect` (a `to_s`, for
example), which drop the values when that code has ended. A call of
`mrb_funcall` or `mrb_toplevel_run` there would leave its last match to the
next run.

### HTTP: a wait and its end

- `Nginx::Async.sleep` arms the timer of the record, and
  `Nginx::Async::HTTP.sub_request` posts an in-memory subrequest whose post
  handler is `ngx_mrb_async_http_sub_request_done`; then the code yields.
  Both raise a `RuntimeError` in a log handler or a filter, and
  `sub_request` also in an `mruby_set` handler, because nginx does not wait
  for that subrequest.
- The handler returns `NGX_DONE` and sets the write event handler of the
  request to `ngx_http_mrb_wait_handler`, which ignores events while the
  record is `WAITING` (`ngx_http_mrb_fiber_wait_on_nginx`). A content
  handler first takes a reference to the request (`r->main->count++`),
  because the content checker drops one for each `NGX_DONE`.
- The wake marks the record `READY`. For the timer,
  `ngx_http_mrb_fiber_wake` also posts the request with the entry kept in
  the record and runs the posted requests of the connection. For a
  subrequest, the first call of the post handler copies the response, and
  every call returns nginx's `rc` unchanged, as
  `ngx_http_auth_request_done` does; nginx then wakes the parent.
- `ngx_http_mrb_wait_handler` sees `READY`, sets the write event handler
  back to `ngx_http_core_run_phases` and runs the phases. `r->phase_handler`
  did not move, so the checker calls the same mruby handler, and
  `ngx_http_mrb_fiber_call_again` resumes the fiber instead of starting the
  code. The handler then returns the result of the code to the checker
  through `ngx_mrb_finalize_rputs`, as a handler that did not wait does.
- nginx calling the handler while its record is `WAITING` gets `NGX_DONE`
  again (a content handler takes another reference), and the code does not
  start again. A record that is `CANCELLED` makes the handler return
  `NGX_ERROR`.
- An `mruby_set` handler runs inside the script of the rewrite module, which
  starts the script from its first directive on each call, so nginx does not
  call it again. `ngx_http_mrb_resume_set`, from the wait handler, resumes
  the fiber, assigns the value to the variable, moves `r->phase_handler` to
  the next handler and runs the phases. After an exception, or when the
  variable cannot get the value, it finalizes the request with 500, since
  no phase checker is left to end it: the rewrite module's handler
  returned already.
- Every wait ends through the wake and the checker of its phase: no timer
  and no post handler resumes a fiber. `Nginx::Async.sleep` and
  `Nginx::Async::HTTP.sub_request` raise a `RuntimeError` in a handler
  that runs inside the Ruby call of another handler (an outer execution
  context has a record of its own) and in a handler whose module context
  an internal redirect replaced, where nginx could not call the handler
  again. ngx_mruby makes neither happen since `Nginx.redirect` with a
  local URI raises outside the phase handlers (below); the check keeps
  every wait on the path of the wake.

### HTTP: the result of a handler and `Nginx.redirect`

- `Nginx.return`, `Nginx.send_header`, `Nginx.status_code=` and
  `Nginx.redirect` with a URL store the result in the record of the fiber
  that runs (`ngx_http_mrb_fiber_set_result`), and an HTTP status also in
  `r->headers_out.status`. `ngx_mrb_finalize_rputs` reads the result of the
  record, so a handler that sets none has no result, whatever an earlier
  handler of the request stored. The exception is a handler whose module
  context an internal redirect replaced during its run: without a result
  of its own, it returns the status that the target stored.
- The first three also store the status as the code gave it in the record
  (`ngx_http_mrb_fiber_set_status`; `Nginx.redirect` with a URL resets it
  to 0). `ngx_mrb_run_request` passes it from the
  record of the handler that ends to `ngx_mrb_finalize_rputs` (the record
  is per run of a handler, and an rputs chain that an earlier handler left
  in the module context does not carry it), which sends the output with
  that status when no status was set after the output, so a
  status set before the output applies to it (decision 6 of
  [docs/proposals/archive/core-alpha1.md](proposals/archive/core-alpha1.md)). The result
  can differ from it: before any output, `Nginx.return Nginx::HTTP_OK` in a
  handler other than a content handler of the main request sets the result
  500, and output that follows still goes out with 200.
- `Nginx.redirect` with a local URI, in a post_read, server rewrite,
  rewrite, access or content handler, keeps the URI in the record
  (`ngx_http_mrb_fiber_defer_redirect`).
  When the handler has ended, `ngx_mrb_run_request` drops its output, logs
  a line at the `warn` level when the code wrote output or set a status
  after the call, calls `ngx_http_internal_redirect`, drops the reference
  that it took with `ngx_http_finalize_request(r, NGX_DONE)` in every phase
  but content, and returns `NGX_DONE`. The request can be freed in that
  call, so nothing of it is used afterwards. In `mruby_set` handlers, log
  handlers and header and body filters, the call raises a `RuntimeError`
  (`Nginx.redirect with a local URI is not available in ...`) through
  `ngx_mrb_exec_require` with the mask of the phase handlers, and makes no
  redirect: no handler of a request runs inside the Ruby call of another
  one (decision 1 of [docs/proposals/archive/core-alpha1.md](proposals/archive/core-alpha1.md)).
- In `mruby_set` handlers, that exception and those of
  `Nginx::Async::HTTP.sub_request`, `Nginx.rputs`, `Nginx.echo` and
  `Nginx::Filter#body` come from `ngx_http_mrb_set_refusal_require`, which
  notes in the record of the handler that the code made such a call
  (`ngx_http_mrb_fiber_mark_set_refusal`). An assignment that
  `ngx_mrb_var_assign` refuses, a host name for `Nginx::Upstream#server=`, a
  `Content-Length` for `Nginx::Headers_out#[]=` that is not one length, and
  the `SystemExit` of `exit` when it ends the code are noted as well. When an exception ends the code after that, whichever it is,
  `ngx_mrb_run_request` returns `NGX_ERROR`, for which ngx_devel_kit ends the
  rewrite script with 500; without such a call it gives the variable an empty
  value and returns `NGX_OK`. On v2 the code could refuse a request with
  these calls or after them, so a request must not go on when they raise. A
  method that works in an `mruby_set` handler on v2 and raises there on v3
  notes its call too. The record carries the note, not the exception, because
  another exception can take the place of that of the call: one of an
  `ensure`, or a `raise` without an argument in a `rescue`.

### Stream: a wait and its end

- The one mruby handler of a session runs in the access phase.
  `Nginx::Stream::Async.sleep` arms the timer of the record and sets
  `ctx->sleeping`, and the handler returns `NGX_DONE`. While the code
  waits, the read handler of the connection is `ngx_stream_session_handler`:
  on a `listen ... proxy_protocol` it replaces the reader of the PROXY
  header until the code resumes, so that a read event runs the phases.
- The timer marks the record `READY` and runs the phases of the session.
  The access checker calls the handler again, and
  `ngx_stream_mrb_fiber_call_again` resumes the fiber; the handler returns
  `Nginx::Stream::Connection.stream_status`, as a handler that did not wait
  does. A UDP session sends through the listening socket, which a worker
  that shuts down has closed. When the fiber resumes in such a worker,
  `ngx_stream_mrb_drop_udp_reply_on_shutdown` therefore replaces `send` and
  `send_chain` of the connection with functions that drop what a later phase
  sends to the client.
- nginx calling the handler while its record is `WAITING` (a datagram of a
  UDP session, bytes from the client of a TCP session) gets `NGX_DONE`, and
  the code does not start again; the bytes stay for the phase after the
  code. With the event methods that report a read event until the bytes are
  read (`select`, `poll`), the handler deletes the read event until the
  code resumes.
- A `WAITING` record of a connection with `c->close` set (nginx sets it when
  `worker_shutdown_timeout` expires) is cancelled: the handler logs
  `shutdown timeout` at the `info` level and returns `NGX_STREAM_OK`, so the
  session ends.

### What ends a wait from outside

- The client closes the connection. HTTP/1.x: nginx does not read from the
  client while the phases run (`ngx_http_block_reading`), so the wait goes
  on and the code resumes; nginx ends the request when it cannot write the
  response. A TCP stream session: the read event runs the handler, which
  returns `NGX_DONE` without reading, so the wait goes on, and the close is
  seen after the code resumes. A UDP session has no close.
- A reload or SIGQUIT. The old worker finishes the waits of HTTP and of
  stream: their timers are not cancelable, so the worker waits for them.
- `worker_shutdown_timeout` expires. HTTP: nginx terminates the request,
  and its cleanup runs the owner hook, which deletes the timer and cancels
  the record. Stream: the handler cancels the wait and ends the session, as
  above.
- SIGTERM. No hook runs, in HTTP or in stream; `mrb_close` in the cleanup
  of the cycle pool frees the fibers.

No test covers HTTP/2 or HTTP/3 yet: the harness has no client for them.

### Tests and counters

The cases that pin this model are in `test/t/cases/`:
`async_resume_result.rb` (the same end with and without a wait, per
phase), `async_result_isolation.rb` (the result of a handler is its own),
`async_subrequest_return.rb`, `async_set_var.rb`, `redirect_async.rb`,
`redirect_nested.rb`,
`stream_async_sleep_udp_once.rb`, `stream_proxy_protocol_wait.rb` and
`workers.rb` (reloads and `worker_shutdown_timeout`). Their configuration
is in `test/conf/conf.d/`, and that of `workers.rb` in `test/conf/workers/`. The soak build
(`-DNGX_MRUBY_DEBUG_STATS`) reports in `Nginx::Debug.stats` the pending
timers of HTTP (`timers`) and of stream (`stream_timers`), the stream
fibers that hold a slot (`stream_fibers`), and the fibers in the GC root
holders (`gc_root_fibers`). `test/soak/soak.rb` keeps `timers` and
`gc_root_fibers` the same from sample to sample, and checks only that
`stream_timers` and `stream_fibers` are reported.

## Adding newer version nginx support

Edit [nginx_version](../nginx_version) and the versions of the build matrix in
[.github/workflows/test.yml](../.github/workflows/test.yml), and add the
SHA-256 of each new version to the table of
[fetch_source.sh](../fetch_source.sh), with which `build.sh` and `test.sh`
download the source. Take the sum from a tarball whose signature you checked
with the keys of the publisher:

```sh
V=1.31.11
curl -fsSLO "https://nginx.org/download/nginx-$V.tar.gz" -O "https://nginx.org/download/nginx-$V.tar.gz.asc"
for key in arut pluknet thresh sai; do curl -fsSL "https://nginx.org/keys/$key.key" | gpg --import; done
gpg --verify "nginx-$V.tar.gz.asc" "nginx-$V.tar.gz" && sha256sum "nginx-$V.tar.gz"
```

`test/t/cases/source_download.rb` fails when the table lacks an nginx or
OpenSSL version of `test.yml`.

TODO: retirement policy

## Updating mruby

If you want to update [in-tree mruby](../mruby) to latest version, you can use [update-mruby-subtree](../update-mruby-subtree) script. It adds the mruby upstream repo as dep-mruby and pull all changes to the current branch.

Before an update, read the list of fixes applied to `mruby/` under "Do not"
in [AGENTS.md](../AGENTS.md), the upstream commits and the changes of this
repository: the update replaces the tree, so check that the new release has
each of them, apply again those that it does not have, and update the list.

```sh
git checkout -b BRANCH
sh update-mruby-subtree
```

If you want to update to a specific commit, you can specify a ref.

```sh
sh update-mruby-subtree REF
```

The script runs `git subtree pull --prefix=mruby --squash dep-mruby REF`, so
the merge starts from the last subtree squash in the history of `mruby/`.
When that squash is old, or when `mruby/` was changed by commits that were
not subtree pulls, the pull stops with conflicts under `mruby/`. Do not
resolve them by hand (files under `mruby/` are not edited by hand, except
for the upstream commits that AGENTS.md lists, applied again after the update).
Instead, inside the merge that stopped, replace the subtree with the exact
tree of the ref, and commit the merge:

```sh
git rm -r -q --cached mruby
rm -rf mruby
git read-tree --prefix=mruby/ -u REF^{tree}
```

Use the commit id for `REF` here if the tag was not fetched as a local tag;
`update-mruby-subtree` fetches the ref only into `FETCH_HEAD`. `git read-tree`
writes every file of the tree, also the ones that `.gitignore` of this
repository would keep out of a `git add` (for example `mruby/Makefile` and
files under `mruby/lib/mruby/build/`). Before you commit, check that the
index holds the tree of the ref under `mruby/`; the two commands must print
the same id:

```sh
git write-tree --prefix=mruby/
git rev-parse REF^{tree}
```

Then commit the merge, and put the two ids in the commit message:

```sh
git commit
```

After the commit, `git rev-parse HEAD:mruby` prints the same id.

The squash commit that `git subtree` made is the second parent of the merge
and records `git-subtree-split: <commit of REF>`, so the next update merges
from that commit instead of the older squash. Commit the merge alone, with
nothing outside `mruby/`, and make the build changes in the commits that
follow.

### Prism

Since mruby 4.1, the mruby compiler is built on
[Prism](https://github.com/ruby/prism), and the tree of mruby has
`mrbgems/mruby-compiler/lib/prism` as a git submodule. The subtree merge
brings only the gitlink of that submodule, so after the merge `mruby/` has
no Prism sources, and the mruby build stops at
`git submodule update --init lib/prism`. Right after the merge commit, run
[vendor-mruby-prism](../vendor-mruby-prism) and commit its result alone:

```sh
sh vendor-mruby-prism
git commit
```

The script reads the commit of ruby/prism from the gitlink in `HEAD`,
fetches that commit, replaces the gitlink with the files of that commit
that the build of mruby-compiler reads (`src/`, `include/`, `config.yml`,
`templates/template.rb` with the templates of the files that it renders,
and `LICENSE.md`), stages them, and stops unless each staged file is the
same blob as in that commit. Put the commit of ruby/prism in the commit
message. In the next commit, write the same commit and its version
(`PRISM_VERSION` in `include/prism/version.h`) into the entry of Prism in
[dist/vendored_sources.json](../dist/vendored_sources.json). To vendor
another commit of ruby/prism, give it as the argument
(`sh vendor-mruby-prism COMMIT`).

At the next `update-mruby-subtree`, this repository has files where the
tree of mruby has the gitlink. When the new ref names the same commit of
ruby/prism, the merge keeps the vendored files. When it names another
commit, the merge changes the gitlink on one side and the vendored files on
the other, and can stop with a conflict at that path. In both cases, finish
the merge with the `git read-tree` steps above, which give `mruby/` the
exact tree of the ref with its gitlink, and then run `vendor-mruby-prism`
again.

`NGX_MRUBY_CORE_GEMS` in [build_config.rb](../build_config.rb) names the mruby
core gems that ngx_mruby builds, so an update does not change them by itself.
The mruby build stops when a listed gem is not in the new `mruby/mrbgems`:
remove it from the list, or replace it, as a decision of its own. To build
anyway while you work on the update, set `NGX_MRUBY_ALLOW_MISSING_CORE_GEMS=1`;
the build then skips the missing gems with a notice. Gems that the new mruby
adds are not built until you add them to the list.

After the update, remove `mruby/build`, build with `sh test.sh`, and commit the
`build_config.rb.lock` that rake wrote with the update: the lock records the
version of mruby. rake writes the lock at the end of a build, and the check of
`NGX_MRUBY_CORE_GEMS` stops the build while rake loads `build_config.rb`, so
rake writes no new lock until every listed gem is found or
`NGX_MRUBY_ALLOW_MISSING_CORE_GEMS=1` is set. A dependency that the new mruby
provides as one of its own gems is no longer cloned, but rake keeps its entry
in the lock, so delete that entry (see "Gem commits" in
[docs/install/README.md](install/README.md)).

## Updating ngx_devel_kit

If you want to update [in-tree ngx_devel_kit](../dependence/ngx_devel_kit) to latest version, you can use [update-devkit-subtree](../update-devkit-subtree) script. It adds the ngx_devel_kit upstream repo as dep-ngx_devel_kit and pull all changes to the current branch.

```sh
git checkout -b BRANCH
sh update-devkit-subtree
```

If you want to update to a specific commit, you can specify a ref.

```sh
sh update-devkit-subtree REF
```

## Promoting v3 to master

Until v3 is promoted, `master` is the v2 line, v3 is developed on `next`, and
`v2.x` is a copy of `master`: an administrator updates it right after each
merge into `master` ([AGENTS.md](../AGENTS.md#branches-and-pull-requests) has
the command), and the workflow
[mirror-v2x.yml](../.github/workflows/mirror-v2x.yml) fails when `v2.x` does
not follow. The promotion merges `next` into `master` at v3.0.0, so that
`master` becomes the v3 line and `v2.x` keeps the v2 line (see
[Branch strategy](../README.md#branch-strategy)). This section is the
procedure.

Agents prepare the pull requests, run the checks and, after the owner's
go-ahead, publish the releases with their tags, as
[AGENTS.md](../AGENTS.md#branches-and-pull-requests) says. The steps below
also give the owner the go for the promotion and the repository settings of
steps 2 and 3, as decided on 2026-12-11 (see "Decisions on the promotion" below).

The repository has seven rulesets (as of 2027-01-01). Step 3 changes the first
four:

- `protected-lines`, on `master` and `next`: changes only through pull
  requests, merged with a merge commit, the `ci-ok` check must pass, no
  deletion, no force push. Admins
  can pass over it for a pull request. The merge of a fix from an advisory
  needs a wider exception for a moment (`docs/releases/README.md`).
- `owner-approves`, on `master` and `next`: a pull request needs the approval
  of the owner of the code (`.github/CODEOWNERS`), and someone other than
  the one who pushed last has to give it. Repository admins are exempt, so
  the owner's own pull requests need none ("Review and merge" in
  [AGENTS.md](../AGENTS.md#review-and-merge)).
- `v2x-mirror`, on `v2.x`: no deletion, no force push.
- `v2x-update-by-admin`, on `v2.x`: only repository admins update it. No
  workflow can be an exception: a ruleset of a repository that a personal
  account owns cannot exempt GitHub Actions.
- `release-tags`, on `v*` tags: only repository admins create, move or delete
  them.
- `no-branch-shaped-tags`, on the tags `v*.x`, `next`, `master` and `main`:
  nobody can create them, so that a name such as `v2.x` always means the
  branch.
- `no-tag-shaped-branches`, on the branches `v*` other than `v2.x`: nobody
  can create them, so that a name such as `v2.8.2` always means the tag.

The settings of the repository allow a merge commit only, too, and give it the
title and the description of the pull request. A merge commit keeps the commits
of the pull request as they were made and reviewed, with their messages. A squash
makes one commit of them, and a rebase makes new ones in their place.

`GITHUB_TOKEN` can only read by default, and GitHub Actions cannot approve a
pull request. A workflow that writes asks for that permission itself. Together
with the rulesets, this keeps an account that has write access and is not an
administrator's from changing `master` or `next` alone.

### Conditions

The owner checks that all of these hold and gives the go before step 1:

1. A `v3.0.0-rc.N` pre-release is tagged on `next`, CI passed on it, and no
   defect reported against it blocks the release. No date and no period is
   set for the release (see "Decisions on the promotion" below).
2. The v3 migration guide and the release notes of v3.0.0 are complete.
3. The last v2 release before the promotion is tagged on `master`, and the
   entries of its release notes are recorded. v2 fixes merged after that tag
   go out in the next v2 release from `v2.x`.
4. The questions of "Decisions on the promotion" below are decided and
   recorded (2026-12-11). Step 4 describes the branches as they are after the
   promotion, and that text depends on what `next` becomes, how fixes travel
   between the lines and which version the site shows.

### Steps

1. **Final merge-up (agent).** Merge `master` into `next` with a pull request,
   as for every merge-up, so that `next` has every v2 fix. From here until
   step 5, merge nothing else into `master`. If a v2 fix cannot wait, merge it
   before step 2 and repeat this step.
2. **Stop the updates of `v2.x` (owner).** Check that `v2.x` and `master`
   point at the same commit: `git ls-remote origin refs/heads/master
   refs/heads/v2.x` prints one id twice. If the ids differ, update `v2.x`
   (`git fetch origin && git push origin origin/master:refs/heads/v2.x`) and
   check again. When `v2.x` has commits that are not on `master`, git refuses
   that push, and the job log of the workflow (`gh workflow run mirror-v2x.yml
   --ref master`) says how to repair `v2.x`. When the ids match, disable the
   workflow with `gh workflow disable mirror-v2x.yml`. From here on, `v2.x`
   stays at the last v2 commit, and nobody pushes `master` to it. Do this
   before step 5: the merge commit of step 5 has the tip of `v2.x` as its
   first parent, so an update of `v2.x` after that merge would fast-forward it
   to v3, and the workflow, if it still ran for that push, would ask for that
   update. Step 3 makes GitHub refuse such a push, and step 4 removes the
   workflow file from the merge commit of step 5.
3. **Protect `v2.x` like the other lines (owner).** Add `refs/heads/v2.x` to
   the targets of `protected-lines` and `owner-approves`, and delete
   `v2x-mirror` and `v2x-update-by-admin`. From then on, `v2.x` changes only
   through pull requests, under the same rules as `master`. CI needs no
   change: [test.yml](../.github/workflows/test.yml) already runs on pushes
   and pull requests to `v*.x`.
4. **Prepare `next` (agent).** Two pull requests to `next`, merged in this
   order:
   - A pull request that deletes `.github/workflows/mirror-v2x.yml` and
     describes the branches as they are after the promotion: the branch
     strategy in README.md, the branch table and rules in AGENTS.md, the
     supported versions in SECURITY.md, and "Target branch" in
     `.github/PULL_REQUEST_TEMPLATE.md` (v2 fixes target `v2.x`, v3 fixes
     target `master`). It points the badges of README.md at `master`:
     their images (`branch=next`) and their links
     (`query=branch%3Anext`). It also adds to `.github/dependabot.yml` a
     second `github-actions` entry with `target-branch: "v2.x"`, so that
     the file has it on `master` from step 5 on. Dependabot reads that file
     only from the default branch, and an entry without `target-branch`
     updates only the default branch, so without the new entry nothing would update the
     SHA-pinned actions in the workflows of `v2.x` while v2 is supported.
     It also moves the site with the lines, so that pages of an unreleased
     v3.1 never become the current version ("Repository layout and the
     generator" in
     [`site/README.md`](https://github.com/matsumotory/ngx_mruby/blob/next/site/README.md#repository-layout-and-the-generator)
     on `next`):
     `.github/workflows/site.yml` runs on and deploys from `master` and
     builds `/v2/` from `docs/` of `v2.x`, and `site-v2.yml` and
     `site-dispatch.yml` are removed.

     Other workflows, scripts and documents name a branch as well, and the
     same pull request changes them. The list comes from reading every
     workflow and script of `next` on 2026-12-23; search again before the
     promotion, because the files change until then:
     - `examples.yml`, `images.yml` and `tarball.yml`, which run on ready
       pull requests to `next` only: add `master`, which v3 fixes target
       after the promotion.
     - `codeql.yml`, which runs on pull requests and pushes to `master` and
       `next`: add `v*.x`, because the v2 code leaves `master` and the weekly
       run scans only the default branch.
     - `valgrind-nightly.yml`, whose schedule runs from the file on `master`:
       list `master`, `next` and, while v2 is supported, `v2.x`. The copy on
       `next` lists only `next`: merged as it is in step 5, it would end the
       nightly runs of `master` and of the v2 code.
     - `nginx-tests-nightly.yml`, which starts `nginx-tests.yml` on `next`:
       start it on `master` as well, which has that workflow from step 5 on.
     - `gem-heads.yml`: check out `v2.x` for the weekly report. The report is
       there because the v2 line commits no gem lock, and the default branch
       of step 5 has one.
     - In `site/`: the branch that the links to the repository name
       (`GITHUB_REF` in `scripts/lib/site.mjs`), the branches of the badges
       (`scripts/lib/project-badges.mjs`, `scripts/check-project-badges.mjs`),
       the branch that a deployment comes from (`BRANCH` in
       `scripts/check-live.mjs`, and `scripts/lib/deployment-evidence.mjs`),
       the tree of the v2 pages in `scripts/check-ci.sh` (`origin/v2.x` in
       place of `origin/master`), and the tests that hold these names
       (`scripts/test-site-workflow.mjs`, `scripts/test-deployment-evidence.mjs`).
       Left as they are, the pages under `/v2/` link to the files of v3
       without an error, and the job `verify-live` fails after the merge of
       step 5.
     - The commands and links for users: `examples/`, `docs/install/README.md`,
       `docs/guides/agent-proxy.md` and `docs/guides/proxy-examples.md` with
       their Japanese pages point at `master`. This command lists them, with
       the badges: `git grep -n -E 'ngx_mruby/(tree|blob|raw)/next|branch%3Anext|--branch next'`.
       The links to `docs/HANDOFF.md` and `docs/proposals/`, that of
       SECURITY.md among them, stay on `next`.
     - The text that names `next` or a pre-release without a link: the table
       of the branches in CONTRIBUTING.md, the install guide, the guides ("you
       can try it in the pre-releases since ...", "on `next`") and the home
       page, with their Japanese pages.
     - AGENTS.md says that `docs/HANDOFF.md` and `docs/proposals/` are only on
       `next`. After step 5, `master` has both as of the last merge of
       `next`, and the current ones stay on `next`.
     - `docs/releases/README.md` and `docs/test/README.md` say which branch a
       release is cut from and which branch a workflow runs on.
   - The check pull request of
     ["Before the tag"](releases/README.md#before-the-tag) for
     `docs/releases/v3.0.0.md`. As that section says for `next`, its range
     starts at the last `v3.0.0-rc.N` tag, it confirms that the v2 pull
     requests brought by the merges of `master` into `next` since that tag
     (including step 1) have their entries in the v2 file, and it copies
     into `v3.0.0.md` the entries of the v2 release that is not tagged yet
     (the v2 fixes merged after the last v2 release of condition 3), because
     v3.0.0 ships them first. After this pull request, merge nothing else into
     `next` until step 5.
5. **Promote (agent, on the owner's go that day).** A pull request with head
   `next` and base `master`, merged with a merge commit when the conditions of
   "Review and merge" in [AGENTS.md](../AGENTS.md#review-and-merge) hold, as
   for every pull request, and only after the owner has given the go-ahead
   that day for the release of step 6 right after it, so that `master` is
   not an untagged v3 line in between. It has no conflicts, because step 1
   merged `master` into `next`. `master` stays the default branch; nothing about the default
   branch changes. Right before the merge, the owner changes the deployment
   branch rule of the `github-pages` environment from `next` to `master`
   (Settings, Environments, `github-pages`, "Deployment branches"), so that
   the push of the merge deploys the site from `master`. No other pull
   request to `master` is open at that point: move the v2 ones to `v2.x`
   first (`gh pr list --base master`, then `gh pr edit <number> --base
   v2.x`), because after the merge they would target the v3 line.
6. **Tag and release (agent, after the owner's go-ahead), right after step
   5.** Release `v3.0.0` at the merge commit of step 5, not marked as a
   pre-release, by the steps of
   ["The tarball and the images of a v3 release"](releases/README.md#the-tarball-and-the-images-of-a-3x-release):
   a draft first, the tarball from a run of `tarball.yml` on `master`, and
   then the publication, which creates the tag. Releasing at that commit instead
   of the merge commit of the check pull request is the "later commit" case of
   ["Before the tag"](releases/README.md#before-the-tag): the check is
   repeated for the pull requests merged after the check pull request. The
   only one is the promotion of step 5, and it needs no entry: `master` is an
   ancestor of `next` after step 1, so the merge commit of step 5 has the same
   tree as `next` and changes nothing that a configuration, script or build can
   observe.
7. **Announce (agent).** A pull request to `master` that adds the release date
   of v3.0.0 and the end of v2 support (twelve months later) to README.md and
   SECURITY.md. A pull request to `v2.x` that:
   - describes `v2.x` as the v2 line in its README.md, AGENTS.md, SECURITY.md
     and pull request template;
   - deletes its copy of `mirror-v2x.yml` (that copy never runs, because only
     pushes to `master` trigger it);
   - points the absolute links to `master` in its files at `v2.x`, because on
     `v2.x` they would lead to the v3 files: the `tree/master` and
     `blob/master` URLs of this repository (24 on 2026-10-04, in README.md,
     `docs/` and the pull request template), the CI badge
     `badge.svg?branch=master` in README.md and the download link
     `archive/master.zip` in `docs/install/README.md`;
   - adds `-b v2.x` to the clones of the default branch
     (`git clone https://github.com/matsumotory/ngx_mruby.git` without `-b`)
     in `docs/install/README.md`. Without it, a v2 user who follows the
     install guide on `v2.x` gets v3;
   - points its copies of `site-v2.yml` and `site-dispatch.yml`, which run
     only for `master`, at `v2.x`, and makes the dispatch start `site.yml`
     with `--ref master`, so that a change to the v2 documentation still
     reaches `/v2/`.

   This command lists the links, the badge and the clones:
   `git grep -n -E 'ngx_mruby/(tree|blob|archive)/master|branch=master|clone https://github\.com/matsumotory/ngx_mruby'`.
8. **Afterwards.** v2 fixes target `v2.x`, and v3 fixes target `master`. Each
   v2 release is published so that it does not become the
   repository's latest release, which stays with v3:
   `gh release create <tag> --latest=false`. Through the REST API,
   `make_latest` defaults to `true` for a published release; in the web form,
   leave "Set as latest release" unselected.

### Decisions on the promotion

These were decided on 2026-12-11 and are recorded in item 19 of section 7 of
the v3 plan (`docs/proposals/v3-plan.md` on `next`). Condition 4 asks for them
before step 1.

- **What `next` becomes after the promotion.** It stays the development
  branch of the next minor release (v3.1), with pre-release tags, so that
  `master` is the released v3 line that users of the default branch build, as
  it is the released v2 line today.
- **How long the last release candidate stays out before v3.0.0.** No date
  and no period is set. When v3.0.0 is released is decided at that time, from
  the state of the last release candidate and the reports against it, which
  a period set in advance does not show (amended on 2026-12-27; before, it
  was to be out for two weeks).
- **How a fix that both lines need travels after the promotion.** It is
  merged into `master` first and backported to `v2.x` on a
  `backport/v2.x/<topic>` branch, the name AGENTS.md already gives backports.
  Merging `v2.x` into `master` would also bring changes made only for v2.
- **Who gives the go for the promotion and changes the repository settings
  in steps 2 and 3.** The owner. Whether condition 1 holds is a judgment, the
  go-ahead for the release of step 6 is the owner's, and the settings need
  admin rights; a mistake there lets `v2.x` move to v3. AGENTS.md does not
  cover the go or the repository settings yet.
- **The last v2 release on `master`** (condition 3) is v2.8.0, or a later
  v2 release when one is tagged on `master` before step 1. v2.8.0 moves the
  bundled mruby of the v2 line from 3.3.0 to 4.1.1, because mruby 3.3.0 has
  published memory-safety defects and mruby makes no maintenance releases of
  3.x (decided on 2026-12-12).

Which version the site shows after the promotion was decided on
2026-10-15 (Q1 and Q4 in section 7 of the site proposal, archived as
[`docs/proposals/archive/site.md`](https://github.com/matsumotory/ngx_mruby/blob/next/docs/proposals/archive/site.md#7-decisions-2026-10-15)
on `next`; `site/README.md` there describes the site that follows from it). The site, ngx.mruby.org, is built from `docs/` by
`.github/workflows/site.yml` on `next` and deployed by GitHub Actions:
v3 from `next` at the unprefixed paths, and
v2 from `master` under `/v2/`. From the promotion on, the unprefixed
paths show the released v3 from `master` and `/v2/` shows v2 from
`v2.x`: steps 4, 5 and 7 move the workflows and the deployment branch
rule.

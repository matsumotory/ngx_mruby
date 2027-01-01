The tests of ngx_mruby run with CRuby and send their requests from it.
ngx_mruby test is very earlier and experimental version. 

Welcome pull-request!
## Add test
##### Add location config to ``test/conf/nginx.conf``
```nginx
# Nginx.hello test
location /mruby {
    mruby_content_handler build/nginx/html/unified_hello.rb cache;
}
```
##### Add hook script into ``test/html/`` if you need the script for location config
```ruby
# test/htdocs/unified_hello.rb
if server_name == "NGINX"
  Server = Nginx
elsif server_name == "Apache"
  Server = Apache
end

Server::rputs "Hello #{Server::module_name}/#{Server::module_version} world!"
```
##### Add test code to ``test/t/ngx_mruby.rb``
```ruby
assert('ngx_mruby', 'location /mruby') do
  res = HttpRequest.new.get base + '/mruby'
  assert_equal 'Hello ngx_mruby/0.0.1 world!', res["body"]
end
```

The test client is `test/t/client.rb`. `test.sh` runs `test/t/ngx_mruby.rb`
and each case file with CRuby (3.0 or later, as for the build of mruby) and
loads the client first with `ruby -r`. The client defines `HttpRequest`,
`SimpleHttp` and `SimpleTest` with the behavior of the mrbgems
matsumotory/mruby-httprequest, mruby-simplehttp and mruby-simpletest, which
the tests took from the `test` build of mruby before:

- Each request is HTTP/1.0 on a connection of its own, with
  `Connection: close`, `Host`, `Accept: */*` and the header names
  capitalized (`Content-type`) and sorted. The client reads the response
  until nginx closes the connection, without a timeout.
- The response is a `SimpleHttp::SimpleHttpResponse`: `res["code"]` is the
  status as an Integer, `res["body"]` the body, and `res["<name>"]` the
  value of a header by its name in lower case (an Array when the header
  comes more than once).
- `SimpleTest` has the assertions of mruby-simpletest (`assert_true`,
  `assert_equal`, `assert_include`, `assert_raise`, `assert_float` and the
  others) with the same messages, and `skip`, after which the test counts
  as crashed, as with the gem.
- `t.report` prints the counts and raises when a test failed or crashed, so
  the file exits non-zero and `test.sh` stops.

The tests run with binary strings: `test.sh` passes `-E ASCII-8BIT`, and
`test/t/ngx_mruby.rb` and `test/t/cases/_prelude.rb` start with the magic
comment `# encoding: ascii-8bit`. `String#size` therefore counts bytes,
`File.read` and the output of a command are byte strings, and a log with
bytes that are not UTF-8 can still be split into lines. JSON comes from
the standard library (`JSON.parse`), and `usleep` from the client.
`build_config.rb` still has the `test` build of mruby, which the tests do
not use.

`HttpRequest` and `SimpleHttp` have no TLS: an `https` URL is sent as plain
HTTP to its port (443 when it has none). For HTTPS, run
`curl -k` with a URL from `base_ssl(port)`, or
`openssl s_client -connect localhost:<port>`, as the existing tests do (for
example `` `curl -s -k #{base_ssl(18082) + '/'}` `` in `test/t/ngx_mruby.rb`).

## Add a test as a fragment and a case file

Instead of editing `test/conf/nginx.conf` and `test/t/ngx_mruby.rb`, a test
can live in files of its own:

- `test/conf/conf.d/<name>.conf`: a fragment included at the end of the
  `http {}` block. It holds its own `server {}` on a port of its own (18080
  to 18399, of which every number up to 18199 is taken; 18116 by the second nginx that
  `test/t/cases/_second_instance.rb` starts, 18180, 18181, 18185, 18302 and 18369 by
  the nginx of `test/t/cases/_workers.rb`, 18202 to 18204 by the nginx of
  `test/t/cases/_upstream_notify.rb`, and 18205 and 18206 by the nginx and the
  mock upstream of `test/t/cases/_upstream_earlyresp.rb`, and 18275 by the
  mock upstream that `test/t/cases/_sub_request_body.rb` starts for the
  subrequests of `test/conf/conf.d/111-async-sub-request-body.conf`).
  Fragments for `stream {}` go
  to `test/conf/conf.d/stream/` (ports 12345 to 12399; 12357 and 12385 to
  12388 are taken by the second nginx, and 12357, 12379 and 12393 by the nginx
  of `_workers.rb`; 12393-12396 belong to `_udp_wait_session.rb`,
  `_udp_wait_reload.rb` and their upstreams, in separate, sequential
  cases). Every port from 12345 to 12399 has a user on one of the
  branches, so a new stream fragment takes a free one of the other range,
  as `stream/54-match-state.conf` does (18251 to 18254). Write each port as five digits in these ranges, so that
  `TEST_SH_PORT_OFFSET` moves it ("Ports" below). A case of `master`
  reaches `next` by the merge, so a new case takes a port that is free on
  both branches: `git grep` the number on `origin/master` and on
  `origin/next`. Ports below 18110 are allowed. Write `listen
  127.0.0.1:PORT`, not `listen PORT`: with a port alone, nginx listens on
  every address of the machine, and some locations of the suite run the code
  that a request sends. `test.sh` stops at a line of `test/conf/` whose
  `listen`, or whose `add_listener` with its `address:` on the same line, has a
  port alone or with `*`, `0.0.0.0` or `[::]`, unless a comment after it says why
  the case needs every address (`listen 18390; # every address: REASON`). It does
  not read the configurations that a case file writes itself.
- `test/t/cases/<name>.rb`: a test file run after `test/t/ngx_mruby.rb`,
  with `test/t/cases/_prelude.rb` prepended. The prelude defines `base`,
  `base_ssl`, `http_host`, `html_path`, `nginx_t` (runs `nginx -t` on a
  generated configuration), `tcp_client`, `second_instance`,
  `workers_nginx` (runs nginx with a master process and several workers,
  see "Several workers and reloads" below) and
  `suite_path` (the path of a file of the suite in the copy that `test.sh`
  runs: run a CRuby helper as `` `ruby #{suite_path('test/t/cases/_x.rb')}` ``,
  see "Ports" below). It starts
  with `SimpleTest.new` and ends with `t.report`. Files whose name starts
  with `_` are helpers and are not run as cases; `_tcp_client.rb`,
  `_filter_connection_client.rb`, `_request_body_client.rb`,
  `_second_instance.rb`, `_workers.rb`, `_udp_wait_session.rb`,
  `_udp_wait_reload.rb`, `_upstream_notify.rb`, `_upstream_earlyresp.rb` and `_sub_request_body.rb` are CRuby scripts that the prelude helpers and the
  cases run with `ruby`, and `_wait_for_listen.rb` is the CRuby script that
  test.sh runs to wait for nginx (see "Waiting for nginx to listen" below).
  `_first_byte.rb` is the mode `first_byte` of `_workers.rb`, which loads it.
  `_h3_client.py` is the Python script that `HttpVersions` of
  `test/t/client.rb` runs to send a request over HTTP/3 (see "HTTP/2 and
  HTTP/3" below).
  `_h2_client.rb` is the HTTP/2 client that `signature_remote_keys.rb` loads to
  cancel requests at a chosen point, which `curl` cannot do; it uses HTTP/2
  without TLS (`http2 on` on port 18271).
  `_agent_proxy_client.rb` is a CRuby script (3.0 or
  later) that `agent_proxy.rb` runs itself: it loads `test/soak/mock_llm.rb`
  and `test/soak/http_client.rb`, runs the mock LLM upstream on 12372 and
  12373 while it sends its requests (see "Mock LLM upstream" below), and
  prints `key=value` lines.
  `_source_download.sh` is the shell script with which `source_download.rb`
  runs `build.sh` and `test.sh` up to nginx's configure, with a tarball of its
  own and no network.
  `mruby_utf8_string.rb` builds the bundled mruby again, from
  `test/mruby_utf8_string.rb`, under `build/nginx/mruby_utf8_string/`
  (`build_dynamic/` with the dynamic module): this mruby has
  `mrbgems/mruby-onig-regexp` and defines `MRB_UTF8_STRING`, which the build of
  `build_config.rb` does not. `_regexp_utf8.rb` is the script that the case
  runs with it: it prints results, and whether the time and the memory of each
  method stay in proportion to the length of the text. `_string_utf8.rb` prints
  what the String methods of mruby itself give for characters of three bytes:
  the case runs it with this mruby and with the Ruby of the suite, and compares
  the two.
- Hook scripts go to `test/html/` as before; the fragment refers to them as
  `build/nginx/html/<name>.rb`.
- `test/nginx_module/` is a small module of nginx that `test.sh` builds into the
  test nginx. Its directive `test_status_filter STATUS [always];` (context
  `location`) is a header filter that runs after the one of ngx_mruby and
  answers with the status instead of sending the header, as the `image_filter`
  of nginx does with 415, which needs libgd
  (`test/t/cases/body_filter_status.rb`). No other build has it.

`test.sh` copies the fragments, from its copy of the suite ("Ports" below),
into the built nginx's `conf/conf.d/` with the same substitutions as
`nginx.conf`, and runs every case file in turn. A
failing case makes `test.sh` exit non-zero, like a failing assertion in
`test/t/ngx_mruby.rb`.

`async_sleep_many.rb` checks one content handler that sleeps 1,000 times
for 1 ms on port 18188, in its own server without server-level handlers.
It requires HTTP 200 with `slept:1000`, then the same `timers` and
`gc_root_fibers` from `Nginx::Debug.stats` as before the request. Each
exchange uses `tcp_client` with its 60-second limit and completes at EOF;
missing counters or an unavailable stats endpoint fail the case. These
counters observe pending timers and held fibers, not the request pool size.
`test.sh` defines `NGX_MRUBY_DEBUG_STATS` for nginx and ngx_mruby so this
check runs in every suite build. After updating an existing build, run a
full `sh test.sh` after removing `build/nginx-X.Y.Z/objs/Makefile`
(`build_dynamic/` for the dynamic module), so nginx configures the flag
before using `ONLY_BUILD_NGX_MRUBY=1` again. For a dynamic module, run
`BUILD_DYNAMIC_MODULE=1 sh test.sh`. See "Testing" below.

A case that starts nginx itself (`nginx_t`, `second_instance`,
`workers_nginx`) also runs in
the sanitizer cell of CI, where LeakSanitizer appends its report to the
output of a process that leaked and changes that process's exit status. Run
such a case once with the sanitizer build (see "Running the tests under
AddressSanitizer and UndefinedBehaviorSanitizer" below) before opening the
PR. `nginx_t` turns leak detection off for its `nginx -t` run, because
`nginx -t` returns without freeing the configuration it read, so every
allocation of nginx itself would be reported. The stream-only test at the end
of `test/t/ngx_mruby.rb` does the same for the `nginx -s quit` that stops the
nginx it started: that process returns from nginx's `main()` without freeing
the pool that `main()` creates first, and its report would go to the test
runner's `stderr.log`. `second_instance` returns the first sanitizer line of
the second nginx's `error.log` or `stderr.log` as `sanitizer`, and the cases
print the second nginx's `error.log` when the line is set.

### Tests of waiting UDP sessions

`test/t/cases/stream_async_sleep_udp_session.rb` checks sleeps that follow
one another, the exact bytes of a binary payload and the shutdown within
its time limit. Its CRuby helper `_udp_wait_session.rb` runs an nginx and an
upstream that sends back what it receives on ports 12393 to 12396.

`test/t/cases/stream_async_sleep_udp_reload.rb` reloads the configuration
while UDP and TCP sessions wait, and checks what the clients and the
upstreams receive, the access log and the exit of the workers. Its helper
`_udp_wait_reload.rb` uses the same ports.

The cases run one after another: both helpers stop their nginx before the
case `workers`, which uses port 12393, starts. The cases start the helpers
through `suite_path`, so the ports that `TEST_SH_PORT_OFFSET` moves work
as well.

## Required status check

`.github/workflows/test.yml` runs on pull requests to `master`, `next` and
`v*.x`, on pushes to those branches and to `v*` tags, and on "Run workflow".
Its `ci-ok` job is the status check that rulesets require: it fails unless
every job that it lists in `needs` passed or was skipped because the
`changes` job decided so. These are the `changes` job, every job of the
`build` matrix, the `perf` job and the `files` job, and on `next` also
the `soak` job. On `next`, the jobs of the cell that runs nginx under
valgrind on every run of the matrix are among them, so a valgrind error in
that cell fails `ci-ok` ([valgrind in CI](#valgrind-in-ci)). A `FAIL` or
`ERROR` row of the `perf` job fails it on both branches (see "In CI" under
"Performance comparison with callgrind").

A run of `test.yml` for a pull request starts when the pull request is
opened or reopened, when a commit is pushed to its head, and when it is
marked ready for review (`pull_request` with the types `opened`,
`synchronize`, `reopened` and `ready_for_review`). A draft runs no job but
`changes` and `ci-ok`, and the job `ci-ok` is then named `ci-ok (draft)`:
the run tests nothing, GitHub does not merge a draft (condition 7 of
"Review and merge" in [AGENTS.md](../../AGENTS.md)), and under its own name
the pass of that job leaves no `ci-ok` on the head commit, so the head has
no passing `ci-ok` until the run that marking the pull request ready
starts has passed. The other workflows that run on pull requests skip
their jobs for a draft in the same way. A new push to the head of a ready
pull request cancels the run of the previous head and starts a new one. A
move of the base alone starts no run; updating the branch
(`gh api -X PUT repos/<owner>/<repo>/pulls/<number>/update-branch`) pushes
a merge commit to the head and so starts one. The result stands for the
head commit and the base commit of the merge ref at that time, which
"Branches and pull requests" in `AGENTS.md` asks the pull request to
record; condition 2 of "Review and merge" says when a move of the base
makes a new run needed.

A cancelled run of a draft reports no result. Marking a draft ready for
review starts the run that counts, and cancels the run of the draft when
that is still going (`cancel-in-progress`). In that cancelled run `ci-ok`
does not run: GitHub marks it cancelled, as it marks every job of the run
that had not finished, and a cancelled check is not a pass. The draft run
of [#692](https://github.com/matsumotory/ngx_mruby/pull/692) shows this
([run 41193944190](https://github.com/matsumotory/ngx_mruby/actions/runs/41193944190));
before, `ci-ok` ran there on `always()` and failed, and the draft run of
[#678](https://github.com/matsumotory/ngx_mruby/pull/678) left a failed
`ci-ok (draft)` beside the passing `ci-ok` of the run that counted
([run 41191594780](https://github.com/matsumotory/ngx_mruby/actions/runs/41191594780)).
A job that GitHub cancels before it starts keeps the expression of its
`name` as its name, and `gh pr checks` lists a cancelled check as `fail`;
neither is the `ci-ok` of the run that counts.

In every other run `ci-ok` keeps `always()`: when the run is cancelled (by
a newer push, which leaves the failure on the head that the push
replaced, or by "Cancel workflow") before a needed job has finished,
`ci-ok` runs and fails, because the run did not test the commit to the
end. GitHub's documentation defines
`cancelled()` only as "the workflow was canceled" and does not say
whether a needed job that reaches its `timeout-minutes` makes it true; if
it did, `ci-ok` on `!cancelled()` would be skipped, and the skip would
pass the required check. `site.yml` runs on pushes to `next` and on
dispatches only, no ruleset requires its jobs, and its `deploy` job runs
only when its `build` job passed ([Site CI](#site-ci)).

CI is the final check in a clean environment, not the place where a
change is first tested ("Branches and pull requests" in
[AGENTS.md](../../AGENTS.md)). The checks that CI runs for a change run
locally first: the check of the added files ([Files that do not belong
in the repository](#files-that-do-not-belong-in-the-repository)), the
suite with the static and the dynamic module, the suite under the
sanitizers and under valgrind, the callgrind comparison, the soak, the
steps of `examples/start`, nginx-tests, the report of the heads of the
GitHub gems when the change touches `build_config.rb`,
`test/gem_heads.sh` or `.github/workflows/gem-heads.yml` ([Heads of the
GitHub gems](#heads-of-the-github-gems)), the site's checks, zizmor and
the check of the text that the pull request publishes ([Public
text](#public-text)).
The sanitizers, valgrind, the comparison and the soak need Linux; on
macOS they run in a Linux container, as the sections of this file show.
CI keeps for itself only what one machine does not hold, the other cells
of the build matrix (with OpenSSL 3.5.10, and in one cell 4.1.1, built
from source), the x86-64
runner and a clean environment, to which it spreads the local checks,
and the checks that "Branches and pull requests" keeps in CI with their
reason: one, CodeQL ([CodeQL](#codeql)). The check of the published text
also runs in CI, on each edit of the title or the body, which are on
GitHub and not in the commits ([Public text](#public-text)). A failure is then found before the push that
would show it in CI, and when a run fails for a reason of the runner (on
#796, three attempts stopped in the step `install`, where the runner
could not resolve its package mirror), the local result of the same
check shows whether the code is at fault. Before marking a pull request
ready, its author runs the local commands of the checks that the change
touches: `sh test/check_added_files.sh` and `python3
.github/scripts/check_public_text.py` for every pull request, and when
`test/ci/changes.sh` gives `build` `standard` or `full`, the suite with
the static and the dynamic module, under the sanitizers and under
valgrind, as the four standard cells run it (this file describes them;
"Build and test" in AGENTS.md lists them). The author quotes them under
"How was this tested", and the reviewer checks that they are there. A
check that can run locally is not left to CI. The run of a ready pull request runs only the jobs that the
change needs (the tables below) and finishes in about fifteen minutes. On
2026-10-31, a cell of the build matrix took 6 to 14 minutes, and the run of
`test.yml` with the whole matrix for #678 took 15 minutes from its start to
its end
([run 41191594773](https://github.com/matsumotory/ngx_mruby/actions/runs/41191594773)).
The jobs under valgrind take longer ([valgrind in CI](#valgrind-in-ci)), and so
does `perf`: 32 min 47 s in December 2026
([run 51503678082](https://github.com/matsumotory/ngx_mruby/actions/runs/51503678082)).
Two of its scenarios send fewer requests since then, which by estimate leaves
about 25 minutes.
A proposal to add a check to CI says whether it can run locally, why CI
needs it, and how many minutes it adds to the run.

### Which jobs a run starts

`test/ci/changes.sh BASE HEAD` classifies the files that a change touches,
and every workflow that decides by the kind of change reads it, so that
the policy is in that one file (`sh test/ci/changes_test.sh` checks it).
It prints one line per key: the categories `code`, `tests`, `docs`,
`site`, `examples`, `workflows` and `dist`, then `soak` and `perf`, each `true` or
`false`, and `build`, the cells of the `build` matrix: `standard` when
`code` or `tests` is `true`, and `none` otherwise. A renamed file counts
under its old and its new path (`git diff --no-renames`), so that moving a
source file to `docs/` still builds. The job `changes` of `test.yml` also
passes the script the run (a draft, the labels of a ready pull request, a
push, a tag, "Run workflow" and its input `valgrind`), and the script
gives `build` `full`, every cell, or `none` for the runs of the second
table below.

The jobs of the tables, except `codeql`, run on the runner the checks
that the author has already run locally ([Required status
check](#required-status-check)); `codeql` runs only in CI
([CodeQL](#codeql)). `gem-heads` (`.github/workflows/gem-heads.yml`)
decides by its own path filter, not by `test/ci/changes.sh`: it runs on a
ready pull request that changes `build_config.rb`, `test/gem_heads.sh` or
the workflow, and its local counterpart is `bash test/gem_heads.sh
build_config.rb "" .claude/tmp/gem-heads.tsv` ([Heads of the GitHub
gems](#heads-of-the-github-gems)), which the author runs for such a
change. `images` and `tarball` (`.github/workflows/images.yml` and
`tarball.yml`) also decide by their own path filter: `dist/` and the two
workflow files, and for `tarball` also the gems of the build and the files
of mruby that clone them ([Images and the source tarball](#images-and-the-source-tarball)).

| Category | Paths | What a ready pull request runs |
|---|---|---|
| `code` | `src/`, `mrbgems/`, `mruby/`, `dependence/`, `build_config.rb`, `build_config.rb.lock`, `configure`, `configure.in`, `config.in`, `Makefile.in`, `build.sh`, `nginx_version`, and every path that no other category names | `test.yml`: the four standard cells of the `build` matrix (below), `soak` and `perf`. `examples` and `codeql` by their own path filters. No run of `nginx-tests`: the author runs it locally ([Running nginx-tests](#running-nginx-tests)). No run of the case of the observability guide, which runs only with every cell: for the changes that [OpenTelemetry](#opentelemetry) lists, the author runs it locally |
| `tests` | `test/`, `test.sh`, `.github/workflows/test.yml` | `test.yml`: the four standard cells; `soak` when `soak` is `true`; `perf` compares when `perf` is `true`. For a change of `test.sh` or `test/nginx-tests/`, the author also runs nginx-tests locally ([Running nginx-tests](#running-nginx-tests)). The case of the observability guide runs only with every cell; for the changes that [OpenTelemetry](#opentelemetry) lists, the author runs it locally |
| `docs` | `docs/`, the Markdown files at the top, `AUTHORS`, `LEGAL`, `LICENSE`, `MITL` | No job on `next`: the author runs `npm run check:ci` in `site/` ([Site CI](#site-ci)), and `site.yml` checks the merge on the push to `next`. On `master`, the author checks the v2 pages locally ([The v2 pages of the site](#the-2x-pages-of-the-site)) |
| `site` | `site/`, `.github/workflows/site.yml` | No job: as for `docs` |
| `examples` | `examples/` | `examples`; the site as for `docs`. The files of `examples/agent-proxy` that nginx runs (`nginx.conf`, `proxy.rb`, `tables.rb`) are also `tests`, `soak` and `perf`, since `agent_reference.rb` and the scenario `reference_stream_50` run them. `examples` also runs for `test/soak/mock_llm.rb`, the mock providers of `examples/agent-proxy`, by its own path filter |
| `workflows` | `.github/` except `test.yml` and `site.yml` | `zizmor` (all the workflows, these two included); `codeql` for `.github/workflows/` and `.github/codeql/`; `images` and `tarball` for their own files |
| `dist` | `dist/` | `images` and `tarball`, by their path filter: every image cell and the tarball, built and checked, nothing pushed. Nothing in `test.yml`. The author builds the cells that the machine runs first ([Images and the source tarball](#images-and-the-source-tarball)) |

The four standard cells build each link mode and each line of nginx
(mainline 1.31 and stable 1.30) at least once, and run both memory checks:

| Cell | nginx | Module | OpenSSL | nginx runs |
|---|---|---|---|---|
| nginx 1.31.11, static module | 1.31.11 | static | `--with-openssl-src` | directly |
| nginx 1.30.9, dynamic module | 1.30.9 | dynamic | the installed OpenSSL | directly |
| the sanitizer cell | 1.31.11 | static | the installed OpenSSL | built with AddressSanitizer and UndefinedBehaviorSanitizer ([Running the tests under AddressSanitizer and UndefinedBehaviorSanitizer](#running-the-tests-under-addresssanitizer-and-undefinedbehaviorsanitizer)) |
| the cell under valgrind | 1.31.11 | static | the installed OpenSSL | under valgrind ([valgrind in CI](#valgrind-in-ci)) |

Pull requests run these four cells. The cell under valgrind runs as three jobs,
`build (..., valgrind, 1/3)`, `2/3` and `3/3`, each with its own build and a
third of the suite (`TEST_SH_PART`, [Testing](#testing)), so that no job comes
near its limit of 60 minutes and the run of a pull request, which lasts as long
as its slowest job, stays short. Each of the cells
builds OpenSSL 3.5.10 and installs it before it builds nginx; the first cell builds it into nginx as well
(`--with-openssl-src`), the path of `configure.in` and `Makefile.in` that
the cell under valgrind, the same nginx and module against the installed
OpenSSL, does not take. Every cell (the 8 combinations of nginx 1.31.11
and 1.30.9, the static and the dynamic module, and `--with-openssl-src` or
not, among them the cell under valgrind, the sanitizer cell, and nginx
1.31.11 with the dynamic module and NDK linked into nginx, `NDK_LINKED`,
which [Images and the source tarball](#images-and-the-source-tarball)
explains, and nginx 1.31.11 with the static module and
`--with-openssl-src` that builds OpenSSL 4.1.1, the newest release of
4.x, in place of 3.5.10, installs it and builds it into nginx: the cell
sets `OPENSSL_SRC_VERSION`, and the other cells take the 3.5.10 of the
workflow's `env`) still runs in the nightly run under valgrind, on the push
of a tag, before a tag on the tip of the base, in the run of the check
pull request, which has the label `full-matrix`, or with "Run workflow" on
the base when the check needs no pull request ("Before the tag" in
[docs/releases/README.md](../releases/README.md)), and on "Run workflow"
without the input `base` (the second table). A change that only one of the
other cells can show (for example a change for the dynamic module with
nginx 1.31.11) is checked locally with that version (`nginx_version`, or the `NGINX_VERSION` of the
cell, with `BUILD_DYNAMIC_MODULE`), and the pull request can have the
label `full-matrix` to run every cell.

On `master`, a pull request for which `test/ci/changes.sh` gives `build`
`standard` or `full` also runs, locally, the suite with the static module
on the oldest nginx of its build matrix (1.26.3 there), because its four
standard cells do not include that version, and nginx accepts different
configurations in different versions (before 1.27.1, nginx refuses a
stream `server` without a content handler). On `next`, the oldest version
of the list `NGINX_VERSION` of `full_matrix` in
`.github/workflows/test.yml` is 1.30.9, the nginx of the dynamic standard
cell, so the run of every such pull request builds it, and no local run
is added. To run the suite with another version of the matrix locally (a
change that only one of the other cells can show, or the runs of "Security
fixes" in [docs/releases/README.md](../releases/README.md)), write
`nginx_version` as the cells of CI do from their `NGINX_VERSION`, in a
checkout of its own (a `git archive` of the head), so that the change of
`nginx_version` is not committed, and run `test.sh` there without
`ONLY_BUILD_NGX_MRUBY` ([Testing](#testing) says why):

```console
$ V=1.30.9
$ printf 'NGINX_SRC_MAJOR=%s\nNGINX_SRC_MINOR=%s\nNGINX_SRC_PATCH=%s\nNGINX_SRC_VER=nginx-%s\n' $(echo $V | tr . ' ') $V > nginx_version
$ sh test.sh
```

`soak` is `true` when `code` is, or when `test/soak/` or
`test/build_release.sh` changed; `perf` when `code` is, or when the
measurement of the performance comparison changed (`test/perf/`,
`test/build_release.sh` and the scenario files of `test/soak/`). Files
outside these directories that the scenarios use give both: `nginx.conf`,
`proxy.rb` and `tables.rb` of `examples/agent-proxy/`, and
`test/t/cases/_signature_tokens.rb` and `_http_signatures.rb`, which make the
keys, the tokens and the signature of the scenarios `jwt_*` and
`http_signature`. A file of
no category counts as `code`, so a file of a new kind runs everything until
a pull request names it in the script, with the reason. A pull request
that changes several categories runs what each of them runs.

| Run | `build`, `soak` and `perf` |
|---|---|
| Draft pull request | Skipped, and `files` too; the job is named `ci-ok (draft)` |
| Ready pull request | By the categories of the files that its merge commit (`refs/pull/N/merge`) changes against its first parent, the base: the table above. `perf` starts when `build` is `standard` or `full`, and compares when `perf` is `true` or the pull request has the label `perf` |
| Ready pull request with the label `full-matrix` | Every cell and `soak`, whatever the files; `perf` as without the label |
| Push to `master`, `next` or a `v*.x` branch | Skipped |
| Push of a `v*` tag | Every cell and `soak` (`perf` runs on pull requests only) |
| "Run workflow" without the input `base`, or with the input `valgrind` (the nightly run) | Every cell and `soak` (`perf` runs on pull requests only) |
| "Run workflow" with the input `base` alone | As for a pull request against `base`, without labels (`perf` runs on pull requests only) |

The job `changes` reads the labels from the event of the run. A label
added to a ready pull request counts from its next run, which a push to
its head starts, or marking it a draft and ready again (`gh pr ready
--undo`, then `gh pr ready`); a re-run of the jobs keeps the event, and so
the labels it had. The label `full-matrix` goes on the pull request when it
is opened (`gh pr create --draft --label full-matrix`), so that marking it
ready starts the run with every cell; `gh label create full-matrix` adds
the label to a repository that has none.

A change of `test.yml` alone is `tests`, so its run starts the four
standard cells, but not every cell, `soak` or the comparison of `perf`. A
pull request that changes those jobs in `test.yml` runs them with the
label `full-matrix`, with "Run workflow" on its branch (`gh workflow run
test.yml --ref <branch>`), whose job is named `ci-ok (manual)`, or the
comparison with the label `perf`.
The pull request quotes that run as evidence; it is not the run that
condition 2 of "Review and merge" counts, which is the run of the pull
request.

For "Run workflow" with the input `base` (a branch or a commit id), the
files are those that the branch changes since its merge base with `base`,
so that a branch can show what its pull request would run:

```console
$ gh workflow run test.yml --ref claude/topic -f base=next
```

The result of such a run is the job `ci-ok (dry run)`, not `ci-ok`: the
person who starts the run chooses `base`, so its result is not the check
that the rulesets require of the commit. In the same way, a run with the
input `valgrind` names it `ci-ok (valgrind)`: such a run builds the tip of
the branch when it starts, so a run that is cancelled would otherwise
leave a failed `ci-ok` on that commit. Every other "Run workflow" names it
`ci-ok (manual)`: it tests the head of the branch, not the merge commit of
a pull request, and as `ci-ok` on the head it would pass the required
check of a pull request before the pull request's own run has passed. `valgrind-nightly.yml` reads the
result of the run, not the name of the job.

A push to `master`, `next` or `v2.x` runs only `changes`, `files` and
`ci-ok`. Until v3 is promoted, `v2.x` gets only the commits of `master`,
right after each merge. `master` and `next` take changes only through pull
requests, and condition 2 of
"Review and merge" in [AGENTS.md](../../AGENTS.md) has the session merge a
pull request only while the run of the pull request still stands for the
merge: when the base has moved since that run, CI runs again only when both
the pull request and the base's new commits change `code` or `tests`. The
rulesets require `ci-ok`, but not that the
branch is up to date with its base. To build and test the tip of a branch
by itself, use "Run workflow" (`gh workflow run test.yml --ref next`). The
nightly run under valgrind, which the schedule of `valgrind-nightly.yml` on
`master` starts on `master` and on `next`, is such a run ([valgrind in
CI](#valgrind-in-ci)). The other workflows decide on their own when they
run: `site` deploys on every push to `next`, and `codeql` scans pushes to
`master` and `next` that change `src/`, `mrbgems/`, the workflows or its
configuration ([CodeQL](#codeql)); `examples` and `zizmor` run on pull
requests and on "Run workflow", not on pushes, `public-text` on every
ready pull request and on each edit of its title or body ([Public
text](#public-text)), and `nginx-tests` on "Run
workflow" only, which
`nginx-tests-nightly.yml` on `master` starts on `next` every night
([nginx-tests in CI](#nginx-tests-in-ci)). `mruby-master` runs on
"Run workflow" only ([The suite against mruby
master](#the-suite-against-mruby-master)). GitHub runs a schedule only
from the workflow files on `master`, so `image-rebuilds` runs from
`master` too, every day at 03:47 UTC (12:47 JST) and on "Run workflow"
(its copy on `next` does not run on the schedule): it
starts `images.yml` on the newest v3 tag, and on the newest v3 tag
without a pre-release part, for the images whose official nginx base
image changed, and nothing for v2 ("Image rebuilds" in
[docs/releases/README.md](../releases/README.md#image-rebuilds)). The
schedule of `proposals.yml` on `master` reports the proposals of `next`
every Monday ([Proposals](#proposals)). After a deploy, the `verify-live` job of `site`
reads the GitHub Pages environment and deployment through the REST API with
the job's own `GITHUB_TOKEN` (`contents: read`), so that the requests do not
share the anonymous limit of the runner's IP address; on a rate limit
(HTTP 429, or 403 with `Retry-After` or no requests left) it waits
(`Retry-After`, `X-RateLimit-Reset`, else 60 s doubling) and repeats at most
5 times per call, 240 s of waiting in all; any other error fails at once.

`ci-ok` passes a skipped `build`, `soak`, `perf` or `files` job only when `changes`
passed and decided that the run does not need it. For `perf`, which runs
on pull requests only, that is a run whose `build` is `none`, or a run
that is not one of a pull request. A `perf` job that starts and finds no
file to compare (`perf` `false` and no label `perf`) passes without
measuring. A job that was skipped
for another reason (a failed `changes` job) fails `ci-ok`, as does a needed
job that did not pass. A pull request whose run skipped jobs that its
files do not need meets condition 2 of "Review and merge" with that run.

### Files that do not belong in the repository

The `files` job runs `test/check_added_files.sh BASE HEAD TIP`. The script
checks two lists of files:

- the files that the change adds: the paths that `HEAD` has and `BASE` does
  not have (`git diff --no-renames --diff-filter=A`, so a file that is renamed
  or moved counts as added at its new path);
- the files that its commits add: each commit from `TIP` back along first
  parents to `BASE` (`git log --first-parent BASE..TIP`), compared with its
  first parent. A file that one commit adds and a later commit removes stays
  in the history after the merge, so it is checked as well.

A path is forbidden when it matches a pattern of
`test/forbidden_paths.txt`: a session directory or the local settings of an AI
coding agent under `.claude/` (everything there except
`.claude/settings.json`, `.claude/commands/` and `.claude/skills/`, which also
fail below another `.claude/`), a build directory at the top (`build/`,
`build_dynamic/`, `build_soak/`, `build_perf/`) or `mruby/build/`, the build
of the site (`site/dist/`, `site/build-screenshots/`, `site/generated/`,
`site/.astro/`), a file
that `./configure` or the Makefile writes at the top (`Makefile`, `config`,
`config.status`, `autom4te.cache/`, `mrbgems_config`, `.mruby_version`, the
`.openssl_*_done` files, `.openssl_options`), `.vagrant/`, a tag file of GNU Global or ctags, a
`.log` file, `.env` or `.env.*`, private key material, an editor or OS
leftover, `node_modules/`, `__pycache__/` or a `.pyc` file, or a core dump. A
file of the first list fails with exit status 1 when its path is forbidden,
or when it is empty (0 bytes), unless its name is `.gitkeep` or `.keep`. Both
lists include submodule entries (gitlinks),
whatever the git configuration or `.gitmodules` says about ignoring
submodules.

A file with a forbidden path that only the second list has was removed again
by a later commit. No new commit takes it out of the history, and a check
that failed for it would stay red until the commits are rewritten, which is
only for content that must not be seen outside ("What public records hold" in
[AGENTS.md](../../AGENTS.md#what-public-records-hold)). So such a file fails
only when the history must not take it:

- Its pattern starts with `+` in `test/forbidden_paths.txt`. Files of these
  kinds hold secrets, or information that has no shape to look for: `.env`
  files, key material, core dumps (the memory of a process), `config.log`
  and `libtool` of a build (the name of the host), the swap files of Vim (the names of the user and
  the host), and what is under `.claude/` or `.vagrant/`. Others list what a
  directory holds, also the files that git does not track, or hold contents
  in a form that the check does not read: `.DS_Store` (names in UTF-16),
  `Thumbs.db` (small copies of pictures, with their names), the tag files of
  GNU Global and ctags, and `node_modules/.cache/` (often compressed). A copy
  of a key, of `config.log` or `libtool`, or of a tag file (`~`, `.orig`,
  `.rej`) fails like the file.
- A version of it, the one that was added or a later one, holds a secret or a
  local absolute path. The contents are read with the patterns of
  [Public text](#public-text) (`check_public_text.py --blobs`), those of
  binary files too: Python's bytecode, for example, has the path of its
  source. What is compressed in a file, or written in UTF-16, is not seen.
  A local path fails here, while [Public text](#public-text) only prints one
  in a line that a later commit removes. Such a line is often an example or a
  command in a text, which was then written in another way. In a file of a
  forbidden path, a tool wrote the path of the machine that it ran on.
- All such files together add more than 1 MiB to every clone
  (`history_limit` in the script). What counts is the size of a pack with
  the contents that neither the base nor the head has, so a log that
  compresses well, or a file that was moved, adds little. The limit is for
  the sum, because the history of `next` grew to hundreds of megabytes with
  pictures of less than 400 kB each. A clone of `master` alone has about
  11 MB (January 2027), so 1 MiB is a tenth of it.

The script names any other such file with the commit that added it, and the
exit status stays 0: leave the commits as they are.

The script prints each failing path with the pattern and its line in the
pattern file, with "empty file" or with what it holds (never the text
itself), and with the commit that added it. When every file passes, it prints
how many files it checked and exits 0. It exits 2 when the pattern file or
`.github/scripts/check_public_text.py` is missing, a pattern is invalid, a
revision is not in the repository, the repository is a shallow clone or a git
command fails. It reads only the pattern file and the git repository, and
runs `check_public_text.py` with Python 3 for the contents. In a clone without
the contents of files (`git clone --filter=blob:none`), git fetches those that
are read. `sh test/check_added_files_test.sh` tests the script in a few
seconds; run it after a change of the script, the pattern file or
`check_public_text.py`.

The commits follow first parents only. A merge commit among them is compared
with its first parent, so the files that its second parent brings in are
checked at the paths they have in the repository, and the commits of the
second parent are not checked one by one. This keeps out the squashed commit
of a subtree merge (`./update-mruby-subtree`), whose paths lack the `mruby/`
prefix. It also means that the check does not see a file that a commit of a
merged side branch adds and a later commit of that side branch removes.

For a pull request, the job checks out the merge commit of the pull request
with the whole history (`fetch-depth: 0`). It compares the merge commit with
its first parent, the base branch that the pull request was merged into, and
checks the commits from the head of the pull request (the second parent) back
to that base. So a pull request whose branch is behind its base is not blamed
for the files that the base removed in the meantime. For a push to a branch,
the job compares the previous tip of the branch (`github.event.before`) with
the pushed commit, and checks the commits between them. A tag push, a push
that creates a branch and a manual run have nothing to compare, and the job
passes. A pull request that changes the script or the pattern file is checked
with its own version of them, so the review of the pull request covers that
change.

`test/forbidden_paths.txt` holds one POSIX extended regular expression (as
`grep -E` reads it) per line, matched against the path from the top of the
repository. A line that starts with `+` is a pattern of files that fail also
when a later commit removes them (above), and it decides over the patterns
after it. A line that starts with `!` is an exception. Otherwise the last line
that a path matches decides, as in `.gitignore`: `.claude/skills/a/SKILL.md`
matches `+(^|/)\.claude/` and then the exception `!(^|/)\.claude/skills/`, so
it passes, while `.claude/skills/a/.DS_Store` also matches `(^|/)\.DS_Store$`
further down and fails. Empty lines and lines that start with `#` are
comments. The patterns must be generic: no names of other projects, people or
hosts.

To run the check before opening a pull request, commit the change and compare
it with the base branch (`origin/next` for a change to `next`). With two
arguments, the script also checks the commits from `HEAD` back to the base.
It needs the whole history, so run it in a clone that is not shallow:

```console
$ git fetch origin master
$ sh test/check_added_files.sh origin/master HEAD
check_added_files.sh: 2 added file(s) checked between origin/master and HEAD and in the 2 commit(s) of origin/master..HEAD, none forbidden or empty
```

When a file fails, remove it from the change (`git rm --cached <path>` keeps
it on disk), or, if it belongs in the repository, change
`test/forbidden_paths.txt` (for an empty file, the script) in the same pull
request and say why in its description.

When a file fails that only an earlier commit has, the check goes on failing
for the commit that added it. Do not rewrite the commits to make it pass: the
branch keeps what was done, in the order it was done. When the file holds
something that must not be public (a private key, an `.env` file), revoke
that first, then ask the repository's owner, without quoting the content,
whether the commits are rewritten. When it fails for its size, or holds
nothing of the kind, name it and its commit in the pull request and ask the
owner, as for every condition of "Review and merge" in
[AGENTS.md](../../AGENTS.md#review-and-merge) that cannot be met.

To find such a file before it is in a commit, stage the change and check
the index, which `git write-tree` writes as a tree:

```console
$ git add -A
$ sh test/check_added_files.sh HEAD "$(git write-tree)"
check_added_files.sh: 1 added file(s) checked between HEAD and c4d0e9f158ace7a6a8a55ac1d0195fb55836d1e5, none forbidden or empty
```

### Public text

`.github/workflows/public-text.yml` checks the text that a pull request
publishes against "What public records hold" in
[AGENTS.md](../../AGENTS.md#what-public-records-hold). It runs on every
ready pull request, whatever its base and its files, and again when the
title or the body is edited; a draft runs nothing. It is not a job of
`test.yml` and `ci-ok` does not need it, but a failure of it is a failed
check on the head, which condition 2 of "Review and merge" does not let
through. The job runs the self-test of the script
(`python3 .github/scripts/test_check_public_text.py`), then
`.github/scripts/check_public_text.py` on the merge commit of the pull
request, with the title and the body read from the event payload of the
run (`--event-file`), which has no limit of size such as that of an
environment variable. It takes a few tens of seconds.

The script reads three things. The lines that the pull request adds,
outside `mruby/`, `dependence/` and `configure` (vendored or generated),
and outside binary files, are read for secrets (the shapes of keys,
tokens and private keys), local absolute paths, e-mail addresses and
wording that names who decided something. So are the lines that each of its
commits adds, because the merge commit takes every commit of the branch to
the base branch: a line that one commit adds and a later one removes is
published too. Of a merge, they are the lines that no parent has, which
the resolution of a conflict wrote (`git log --cc`). The commits that
`origin/master`, `origin/next` or `origin/v2.x` already has are left out
(the check stops a text before it is published), and so are the lines of
the commits that `git subtree` writes for a vendored tree. The messages of
all the commits that are not left out, merges included, and the title and
the body are read for the same, and also for paths under the home
directory, descriptions of the developer's machine, how the work was
divided among those who did it, and billing.
Tracked files are not read for these last kinds, because documentation
for contributors may explain how to run a check on each OS. Addresses
with `noreply`, the contacts in `SECURITY.md`, addresses at the reserved
domains of RFC 2606 and RFC 6761 (`example.com`, `.invalid`, `.test` and
the like), the user information of a URL, the user of a git remote
(`user@host:path`, `ssh://user@host/path`), and the line
`Signed-off-by: dependabot[bot] <...>` with GitHub's support address, which
Dependabot puts at the end of each of its commits, alone on its line, are
not reported. The added lines are read from `git diff` and `git log` with
`core.quotePath=false` and without the attributes of `.gitattributes`, which
could hide the lines of a text file (`.git/info/attributes` of a clone still
can), and a line that starts with `+++ ` is the name of a
file only between `diff --git` (`diff --cc` for a merge) and the first hunk
of that file. For each finding it prints the file or text, the line, the
kind and how to rewrite it, never the matched text, and exits with 1.
Nothing turns a finding off: the line is rewritten, in a new commit,
except for what only a commit holds.

A line that only an earlier commit adds, and a line of a commit's message,
are printed with the commit: no new commit takes them away. A secret there
fails the check, because a new commit does not make the secret safe: revoke
it first, then ask the repository's owner what to do with the commit,
without quoting the value. A line of another kind there does not fail it,
because a check that stayed red would ask for a rewrite of the branch. When
the commit is pushed, name it in the pull request, without quoting the line.
Do not push a commit of either kind that is not pushed yet: "What public
records hold" in AGENTS.md says what to do with it. Commits are rewritten only
with the owner's permission. Run the check before the first push, when
nothing is public yet.

The author runs it before marking the pull request ready, after
committing, with the body in a file (and the title, with `--title-file`);
here `BODY` is the path of that file:

```console
$ git fetch origin next
$ python3 .github/scripts/check_public_text.py origin/next HEAD --body-file "$BODY"
```

It prints nothing and exits with 0 when it finds nothing. `--all` reads
every tracked file with the patterns that it uses for the lines that a
pull request adds, which shows whether a pattern matches text that the
rules allow. `--blobs` reads the contents of files for
`test/check_added_files.sh`. The script and its test use only the standard
library of Python 3.

The job is named `check`. GitHub keeps a check run for every run of the
workflow, and `gh pr checks` shows only the newest check run of each
name. An edit of the title or the body made just before "Ready for
review" can arrive as an event that still sees a draft; its run skips the
job and can start after the run that "Ready for review" started. `gh pr
checks` then shows `check` as skipping, although the check passed.
Condition 2 of "Review and merge" counts the run that checked the head;
this lists the runs of the head commit. `--commit` matches the full SHA
of 40 characters only: a short SHA, such as the heads that PR bodies
quote, lists nothing (`[]`). So `HEAD_SHA` is the full SHA of the head,
which `gh pr view` prints:

```console
$ HEAD_SHA=$(gh pr view <number> --json headRefOid --jq .headRefOid)
$ gh run list --workflow public-text.yml --commit "$HEAD_SHA" --json databaseId,event,conclusion,createdAt
```

A run whose `conclusion` is `success` checked the head and passed. A
skipped run checked nothing. An edit of the title or the body of a ready
pull request starts a run that does not skip, which becomes the newest
`check`.

<a id="the-2x-pages-of-the-site"></a>

## The v2 pages of the site

The site ngx.mruby.org is built on `next` (`site/` there, and
`site/README.md` there for how it is built). Its v2 pages under `/v2/`
are built from `docs/` on `master`. A pull request to `master` runs no
job for them: local verification covers the site before a PR is ready,
while the push to `next` builds and deploys it. The author of a pull request
that changes `docs/`, the Markdown files at the top, or a file that they
link to, runs these checks locally before marking it ready, and quotes
them under "How was this tested":

- The relative links and anchors of the Markdown files that git tracks,
  with `check_links.py` of `next`, which `master` does not have. From the
  top of the checkout of the pull request, with `T` a directory of your
  own outside the repository or under `.claude/tmp/`:

  ```console
  $ git fetch origin next
  $ git show origin/next:site/scripts/check_links.py > "$T/check_links.py"
  $ git ls-files -z -- '*.md' ':!:mruby/' ':!:dependence/' | xargs -0 python3 "$T/check_links.py" .
  ```

- The v2 pages built from the pull request: in a checkout of `next`,
  with the Node.js of `site/.node-version` in that checkout (on a machine
  with another version, a version manager or `npx -p node@<that version>`
  gives it),
  after `npm ci --ignore-scripts` and `npx playwright install chromium
  webkit` in its `site/`, `NGX_MRUBY_V2_TREE=DIR npm run check:ci` with
  `DIR` the top of the checkout of the pull request ("Site CI" in
  `docs/test/README.md` on `next`). It builds the v3 pages of `next` and
  the v2 pages from `DIR`, and runs the checks of the site on both, the
  browser checks among them; it compiles the Ruby blocks of the pages
  with `MRBC` or `mruby/build/host/bin/mrbc` of the bundled mruby; when
  neither exists, it says that it skipped them. It prints the commit of `next`; quote it
  with the head of the pull request. The generator stops
  on a link of `docs/` to a file that git does not track, and the checks
  fail on a broken link of the built site, on a v2 page without its
  banner, and when the search of a version shows pages of the other.

  The release notes in `docs/releases/` (`vX.Y.Z.md` and `vX.Y.Z.ja.md`)
  are also v3 pages (`/releases/...` and `/ja/releases/...`) once
  `master` is merged into `next`. This check builds the v3 pages from
  `docs/` of the checkout of `next`, so it does not check a release note
  that the pull request adds or changes as a v3 page, and the checks of
  the Japanese pages of `next` (the spaces between Japanese and Latin
  text, the code blocks, the line breaks) do not read that file. A pull
  request that adds or changes a release note therefore copies that file
  into `docs/releases/` of the checkout of `next` before the run, and
  commits it there in a local commit that is never pushed:

  ```console
  $ git add docs/releases/vX.Y.Z.md docs/releases/vX.Y.Z.ja.md
  $ git commit -m 'Release notes to check (local only, not pushed)'
  ```

  The generator reads only the files that git tracks, and
  `site/scripts/export-docs.mjs` stops with `source must exist at HEAD
  before export` on a page whose source is not in the commit `HEAD`, so
  staging alone stops the build for a new file, while a change of a file
  that `HEAD` already has would go through; the commit serves both. One
  run then checks the file as a v2 page and as a v3 page. `check:ci`
  prints the local commit: quote it with its parent, the commit of
  `next`. Afterwards, remove that checkout or reset it to `origin/next`.
  This keeps the push
  to `next` after the merge of `master` from stopping the deploy of the
  site on those checks.

Two workflows here serve the v2 pages:

- `.github/workflows/site-dispatch.yml` runs on every push to `master`,
  and starts `site.yml` on `next` with `gh workflow run site.yml --ref
  next`, so that the site is built again with the new v2 pages, checked,
  and deployed only when the checks pass. It fails when GitHub refuses
  the dispatch or it cannot name the run that the dispatch started.
- `.github/workflows/site-v2.yml` runs only on "Run workflow" (`gh
  workflow run site-v2.yml --ref <branch>`). It checks out `next` beside
  the branch, builds the site with `site/` and the v3 pages of `next`
  and the v2 pages from the branch's `docs/` (`node
  site/scripts/build-v2.mjs --tree DIR` of `next`), and runs the link,
  banner and search checks above. The built site is the workflow
  artifact `site-v2`. It does not run on pull requests or pushes: on a
  push, the run of `site.yml` that `site-dispatch.yml` starts builds and
  checks the same v2 pages. That run checks the links of the Markdown
  files of `next`, not of `master`: the links of the Markdown files of
  `master` that the site does not render (`AGENTS.md`, for example, whose
  links the generator turns into GitHub URLs) are checked only by the
  author's run of `check_links.py` above.

Neither is in the `needs` of `ci-ok`.

## Supply chain checks

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16057/badge)](https://www.bestpractices.dev/projects/16057)

The badge above is the project's OpenSSF Best Practices badge (passing level), which is separate from the Scorecard results below.

Four more workflows check the supply chain of the build and the code. None
of them is in the `needs` of `ci-ok`, so none of them blocks a merge through
the ruleset; "Review and merge" in `AGENTS.md` asks for every CI check on
the head commit to pass, which includes the `zizmor` and `codeql` jobs of a
pull request that runs them. Like `test.yml`, the ones that run on pull
requests skip their jobs for a draft, and marking it ready for review
starts them.

### Static analysis of the workflows

`.github/workflows/zizmor.yml` runs [zizmor](https://docs.zizmor.sh/) on
ready pull requests that change `.github/workflows/`,
`.github/dependabot.yml` or `.github/zizmor.yml`, and on "Run workflow";
pushes do not run it, because the run of the pull request checked the same
files. It
audits the files under `.github/` with the default persona, including the
audits that query GitHub (for example known vulnerable actions and commits
that are not on the action's repository), and fails on any finding. The
vendored `mruby/` tree has workflows of its own, which ngx_mruby does not
run; they are not audited. The version of zizmor is pinned in the workflow
(`version:`): Dependabot updates the pin of the action but not that input.
Since 2026-12-26, the settings of the repository also require a full commit
SHA in every `uses:` of an action, those inside an action that a workflow
uses included, and GitHub fails a run that names an action by a tag or a
branch.

A finding is fixed in the workflow, or accepted with its reason: by a
`# zizmor: ignore[<audit>]` comment on a line of the finding, with the
reason in a comment above it, or by an `ignore` rule in `.github/zizmor.yml`
with the reason next to it. To run the same check before opening a pull
request (the online audits need a GitHub token):

```console
$ python3 -m venv .claude/tmp/zizmor && .claude/tmp/zizmor/bin/pip install zizmor==1.31.1
$ GH_TOKEN=$(gh auth token) .claude/tmp/zizmor/bin/zizmor --config .github/zizmor.yml .github
```

### OpenSSF Scorecard

`.github/workflows/scorecard.yml` runs
[OpenSSF Scorecard](https://github.com/ossf/scorecard-action) on pushes to
`master`, weekly, and on "Run workflow". Scorecard supports only the default
branch, so pull requests do not run it. It publishes the results to the Scorecard API
(<https://api.scorecard.dev/projects/github.com/matsumotory/ngx_mruby>),
uploads them to code scanning (the repository's Security tab), and keeps the
SARIF file as an artifact of the run for 5 days. Publishing makes the
Scorecard API check the workflow itself, so the workflow has no run steps and
no `defaults`; the comment at its top lists the restrictions.

GitHub disables the scheduled workflows of a public repository after 60 days
without activity in the repository. Then neither this workflow nor the next
one runs on its schedule, and nothing fails. "Run workflow", or enabling the
workflow again (`gh workflow enable scorecard.yml`, `gh workflow enable
gem-heads.yml`), starts them again.

### CodeQL

`.github/workflows/codeql.yml` runs [CodeQL](https://codeql.github.com/)
code scanning for three languages, `c-cpp`, `ruby` and `actions`, and
uploads the results to code scanning (the repository's Security tab). It
runs on ready pull requests to `master` and `next` and on pushes to these
branches that change `src/`, `mrbgems/`, `.github/workflows/` or
`.github/codeql/`, every Wednesday at 04:37 UTC (GitHub runs a schedule
only from this file on `master`, so the weekly run scans `master`), and on
"Run workflow". It
replaces GitHub's default setup of code scanning, which ran on every pull
request and every push; the default setup is turned off in the repository
settings, which the owner manages. The file is the same on `master` and
`next`.

All three languages use `build-mode: none`: for C and C++ CodeQL reads the
sources without a build of nginx and mruby, so the job needs no build.
CodeQL's documentation says that a database made without a build can give
less accurate results than one made from a build
(["Build options for compiled languages"](https://docs.github.com/en/code-security/reference/code-scanning/codeql/build-options-for-compiled-languages)).
The actions are pinned by commit id like those of the other workflows, and
`zizmor` checks the file.

CodeQL is the one check that "Branches and pull requests" in
[AGENTS.md](../../AGENTS.md) keeps in CI: an author does not run it
before marking a pull request ready. The job uploads its results to
code scanning, and GitHub shows the new alerts on the lines that the pull
request changes as annotations in the pull request
(["Triaging code scanning alerts in pull requests"](https://docs.github.com/en/code-security/code-scanning/managing-code-scanning-alerts/triaging-code-scanning-alerts-in-pull-requests)).
A local run would need the CodeQL bundle, about 550 MB for Linux on arm64
in the version that the pinned action uses by default (2.27.3), and the
system requirements of CodeQL list Linux on arm64 and Apple Silicon as
beta ([System requirements](https://codeql.github.com/docs/codeql-overview/system-requirements/)).
CodeQL has not been run locally for this repository.

CodeQL does not analyze the vendored trees, `mruby/` (mruby, with the code
that mruby itself vendors) and `dependence/` (ngx_devel_kit):
`.github/codeql/codeql-config.yml`, which the `init` step of the workflow
reads (`config-file`), lists them under `paths-ignore`. They are upstream
code that the repository takes with git subtree and does not edit by hand
("Do not" in [AGENTS.md](../../AGENTS.md)), so an alert in them would not
be fixed here; a change of them comes with the next update of the subtree.
CodeQL leaves them out, the alerts that code scanning had on them are
dismissed as vendored upstream code, and nothing is reported upstream for
them. GitHub's
documentation says that `paths-ignore` applies to the interpreted
languages, Ruby among them, and to C and C++ analyzed without a build
(["Workflow configuration options for code scanning"](https://docs.github.com/en/code-security/reference/code-scanning/workflow-configuration-options)).

### Heads of the GitHub gems

`.github/workflows/gem-heads.yml` runs `test/gem_heads.sh` every Monday, on
"Run workflow", and on ready pull requests that change `build_config.rb`,
the script or the workflow. For each GitHub repository that a
build clones, it reports the head of the branch that the build takes,
whether the default branch is another branch, whether the repository was
renamed or archived, and whether the head moved since the previous report.
The repositories are:

- the gem of each `conf.gem github:` line of `build_config.rb`, at the line's
  `branch:`, or at `master`, mruby's default when the line has none;
- the gems that these gems, and those of `mrbgems/`, depend on, such as
  `mruby-pointer` of `mruby-redis`, and `mruby/mgem-list`, which has the
  repository of a dependency that names none;
- a library that a gem clones without naming a commit. hiredis is not in the
  report, because `mruby-redis` checks its commit.

The script reads each `mrbgem.rake` as text, and does not run it.

The previous report is the artifact `gem-heads` of the newest successful
scheduled or manual run of the workflow on `master`; artifacts are kept for
90 days. `master` commits no `build_config.rb.lock`, so this report is the
only record of the heads that earlier builds took. A run with no previous
report reports every gem as `new`. A moved head is a warning annotation and
a row in the job summary, with a link that compares the two commits; the job
still passes. A gem whose repository or branch cannot be read fails the job,
and so does a failure to list the earlier runs. A previous report that cannot
be downloaded is a warning, and every gem is then reported as `new`.

To run the script on a checkout (it needs `gh` with a token):

```console
$ bash test/gem_heads.sh build_config.rb "" .claude/tmp/gem-heads.tsv
```

When a run reports a move, a session does the following.

- Read the commits behind the comparison link. Every build of `master`, CI
  included, and every source build of a released v2 tag already takes the
  new head; CI does not run for a move by itself, so run the `test` workflow
  on `master` (`gh workflow run test.yml --ref master`) and read its result.
- When the new head breaks the build or the suite, or changes what a v2
  configuration, script or build observes, report it to the owner with the
  run, and propose a pull request to `master`: a fix, or a `checksum_hash:`
  that pins the gem to the last good commit, with its release notes entry
  (see `docs/releases/README.md`). For the owner's gems
  (`matsumotory/mruby-*`), "Other repositories" in `AGENTS.md` applies.
- On `next`, `build_config.rb.lock` pins each gem, so the move reaches `next`
  only through a pull request that moves the pin; the `perf` job measures
  that pull request like any change of the lock.

## Proposals

`.github/workflows/proposals.yml` runs `.github/scripts/check_proposals.py`
on `docs/proposals/` of `next`, every Monday at 00:53 UTC and on "Run
workflow", and writes its report to the job summary ("Proposals" in
`AGENTS.md` has the rules that it checks). GitHub runs a schedule only from
the workflow file on `master`, and "Run workflow" needs the file there as
well. The job checks out `next` whichever branch the run comes from: the
copy on `master` runs the schedule, and the copy on `next` runs on "Run
workflow" (`gh workflow run proposals.yml --ref next`). The job is the same
in both copies, and a change of it is made in both. No pull request runs
it, and it is not in the `needs` of `ci-ok`.

The script reads each file directly under `docs/proposals/` as a proposal
in progress (`archive/` is not read), and, from the text before its first
`##` heading, the paragraph that starts with `Status:` and the paragraphs
that start with `Next step:` or `Waits for:`, with the latest date
(`YYYY-MM-DD`) in them. From git it takes the date of the last commit that
changed the file, in UTC like the day of the report (`TZ=UTC0 git log -1
--date=format-local:%Y-%m-%d --format=%cd`), so the job checks out the
whole history. Lines inside a code fence are not read: a fenced line that
starts with `Next step:` names no next step, and a fenced `##` line is not
a heading. The report has a table of the proposals with these values,
and a list of those that need a decision, with the reason for each:

- the date that the proposal names has passed (it is before the day of the
  run, in UTC);
- no commit changed it for more than 14 days;
- it names no next step and no wait.

A step after the report writes one warning annotation for each proposal in
the list, so that the page of the run and `gh run view <id>` show them
without the summary. A run that succeeds sends no notification: the report
is read at the start of work, with the steps of "Proposals" in
`AGENTS.md` (the latest run on `master`, or the script in a checkout of
`next` when that run cannot be read or is not recent).

The script exits with 0 whatever the report finds; the job fails only when
the script or its test cannot run (a usage error, a file or history that
cannot be read). To run it and its test on a checkout:

```console
$ python3 .github/scripts/test_check_proposals.py
$ python3 .github/scripts/check_proposals.py
```

`--today YYYY-MM-DD` sets the day of the report and `--days N` the days
without a commit, for a check of a given day.

## Testing
##### build nginx into ``./build/nginx`` and test on ``./build/nginx``
```sh
sh test.sh
```

`test.sh` and `build.sh` download the nginx source over https with
`fetch_source.sh`, which checks its SHA-256 for the versions of its table
("Adding newer version nginx support" in
[docs/DEVELOPMENT.md](../DEVELOPMENT.md#adding-newer-version-nginx-support)).

`test.sh` configures nginx with `--with-debug`, `--with-http_stub_status_module`,
`--with-http_ssl_module`, `--with-http_auth_request_module`,
`--with-http_realip_module`, `--with-http_v2_module`,
`--with-http_v3_module`, `--with-http_slice_module`,
`--with-http_dav_module`, `--with-http_addition_module`,
`--with-http_sub_module`, `--with-http_gunzip_module`, `--with-stream`,
`--with-stream_ssl_preread_module` and the module of `test/nginx_module/`
(see `NGINX_DEFAULT_OPT` and `NGINX_CONFIG_OPT` in `test.sh`, and
[HTTP/2 and HTTP/3](#http2-and-http3) for the OpenSSL that the http3 module
needs), so the test
configuration can use the directives of these modules. CI runs the same
`test.sh` on a fresh checkout. A local build directory keeps the options that
nginx was first configured with: the Makefile configures nginx again only when
`build/nginx-X.Y.Z/objs/Makefile` does not exist (`build_dynamic/...` for
`BUILD_DYNAMIC_MODULE`). After these options change, remove that file and run
`test.sh` once without `ONLY_BUILD_NGX_MRUBY`; otherwise nginx stops at the
test configuration with an "unknown directive" error. After changing
`nginx_version`, `BUILD_DYNAMIC_MODULE` or `NDK_LINKED`, run `test.sh` once without
`ONLY_BUILD_NGX_MRUBY` as well: it then uses another build directory
(`build/nginx-X.Y.Z` of the new version, or `build_dynamic/`), and configures
nginx there when that file is missing in it.

A build with `ONLY_BUILD_NGX_MRUBY` compiles the sources of ngx_mruby again
when the build of mruby numbers its symbols again, after a symbol was added
to or removed from an `mrblib/` of `mrbgems/` for example: `config.in` makes
the objects depend on `mruby/presym/id.h`, which mruby writes again only
when its symbols change. Other headers are not dependencies (`touch` the
`.c` files that include a header that you edited). A build directory whose
nginx was configured before `config.in` added the dependency does not have
it in `objs/Makefile`: remove that file as above and run `test.sh` once
without `ONLY_BUILD_NGX_MRUBY`.

The headers under `mruby/include/` are not dependencies of the objects of
ngx_mruby either, and objects that were compiled with another `struct
mrb_state` make nginx end with a segmentation fault when it starts. When the
last commit that changed `mruby/` is not the one of the build before, the
Makefile removes `mruby/build`; mruby then writes `mruby/presym/id.h` again,
and the objects are compiled again. It does so only in a checkout whose
`.git` is a directory. In a git worktree, where `.git` is a file, in a source
tree without `.git`, and after an edit of these headers that is not
committed, run `rm -rf mruby/build` before the build.

The suite stops at the first file of tests that fails
(`test/t/ngx_mruby.rb`, then each case of `test/t/cases/`). With
`TEST_SH_KEEP_GOING=1`, the files after it run as well: `test.sh` prints a
line `ngx_mruby testing failed:` for each file that failed, names them all
at the end and exits with 1.

To run nginx under valgrind, set the environment variable `NGINX_RUNNER`:

```console
$ NGINX_RUNNER=valgrind sh test.sh
```

valgrind writes its report when nginx exits at the end of `test.sh`, and
`test.sh` does not take valgrind's errors into its exit status (it prints
the exit status of nginx, 99 with the option `--error-exitcode=99` below
when valgrind counted errors). To check a
run as CI does, give valgrind the options of CI and read the `ERROR SUMMARY`
line of the log (see [valgrind in CI](#valgrind-in-ci)):

```console
$ rm -rf build/valgrind && mkdir -p build/valgrind
$ NGINX_HEATTIME=180 NGINX_RUNNER="valgrind --error-exitcode=99 --keep-debuginfo=yes --leak-check=full --show-leak-kinds=definite,indirect,possible --errors-for-leak-kinds=definite,indirect --suppressions=$PWD/test/valgrind.supp --log-file=$PWD/build/valgrind/valgrind.%p.log" sh test.sh
$ grep 'ERROR SUMMARY' build/valgrind/valgrind.*.log
```

`test.sh` builds mruby with a limit of 8192 runtime symbols
(`NGX_MRUBY_SYMBOL_MAX`, which sets `MRB_SYMBOL_MAX` of `build_config.rb`);
every other build keeps 65536, `test/nginx-tests/run.sh`, the soak and the
comparison of performance included. `test/t/cases/core_ext.rb` reaches the
limit: with the 65536 of the default it would have to make eight times as many
symbols. A value of your own is used as it is; the case fails with a limit that
it does not reach. An existing mruby build is not rebuilt when only this value
changes, so remove `mruby/build` first (the case fails there too, instead of
passing without reaching the limit).

`TEST_SH_PART=K/N` runs a part of the suite, with `1 <= K <= N`: part 1 runs
`test/t/ngx_mruby.rb`, and part K runs the K-th of N groups of the case files.
The N parts together run what `test.sh` without the variable runs, each case
in exactly one part. CI uses it for the cells under valgrind ([valgrind in
CI](#valgrind-in-ci)):

```console
$ TEST_SH_PART=1/3 sh test.sh
$ TEST_SH_PART=2/3 sh test.sh
$ TEST_SH_PART=3/3 sh test.sh
```

`test/t/cases/_part.rb` splits the cases by their weight, the seconds that a
case takes under valgrind, so that the parts take about the same time. Its
table lists the cases that take 10 seconds or more, and any other case counts
as 5 seconds. A new case that takes seconds needs no line, and one that takes
minutes needs one: `mcp_checks.rb` had none, and counted as 5 seconds of its 11
to 21 minutes. Change the weights when the parts of CI come to differ much: the
log of a job has the time at which each case starts (`ngx_mruby testing case:
...`). The time of a case also depends on what ran before it in the same nginx:
with the same code, `mcp_checks.rb` took 650 seconds in part 2 of 2 and 1249 in
part 1 of 2. So the table has the longer time of two runs, and for the two cases
of the next paragraph the share of it that is left.

`hash_many_names.rb` has an nginx of its own (`test/conf/private/hash-many-names.conf`, on
a UNIX socket, under `NGINX_RUNNER` as the test nginx is). The heap that its requests
leave behind has many times the slots of the others, and every later full collection in
the same nginx went through them. The weights of the cases after it are still those from
before.

The case of `event_change.rb` in which a client leaves while changed events wait to be
written (`test/t/cases/_event_change_busy.rb`) has an nginx of its own, too. An event of
8 MiB waits behind `limit_rate 1`, the debug log says that it has reached the write
filter, and then the client closes the connection. The blocks of these events come from
`malloc`, which neither the count of the request pool nor that of mruby has, so that the
case compares the memory of the process: after four requests, sixteen more may add 32 MiB.
They added 128 MiB in a build that did not give the blocks back.

`sh test/ci/part_test.sh` checks that every case is in exactly one part, that a
value other than `K/N` stops, that `test.yml` runs every part of a cell under
valgrind, and that the longest of these parts takes at most 1.3 times the
average by the weights. No job of CI runs it: run it after a change of a case
file's name, of the table or of the parts in `test.yml`.

`event_change.rb` and `mcp_checks.rb` send fewer requests when `NGINX_RUNNER`
names valgrind: `test.sh` builds mruby with `MRB_GC_STRESS`, a full GC at every
allocation, and under valgrind one of their requests takes 0.1 to 0.3 seconds
there. The comment at the top of `test/t/cases/_event_change_client.rb` and of
`test/t/cases/mcp_checks.rb` says what is left out. Only requests that go
through the same code again are left out: the functions, lines and branches of the C
code of ngx_mruby and of the gems that the two cases run are the same with both
amounts. That was measured with gcov on a build with `--coverage` (in
`NGINX_EXTRA_CC_OPT`, `NGINX_EXTRA_LD_OPT`, `NGX_MRUBY_CFLAGS` and
`NGX_MRUBY_LDFLAGS`) and one `EVENT_CHANGE_SEED`; measure it again after a
change of what is left out. `TEST_SH_VALGRIND_FULL=1` sends all of
them under valgrind too.

### Waiting for nginx to listen

`test.sh` starts the test nginx in the background (`$NGINX_RUNNER
build/nginx/sbin/nginx &`) and sends the first request only after nginx
accepts TCP connections. It runs `test/t/cases/_wait_for_listen.rb` with
CRuby twice:

- Before it starts nginx, the script waits until no process accepts a
  connection on the ports below. A port that another process listens on
  would make the wait after the start succeed without nginx, so the run
  fails when one still accepts after `NGINX_HEATTIME` seconds, with the
  ports:

  ```text
  wait_for_listen: before nginx starts, 1 of 33 ports still accept connections after 60.05 seconds (limit 60.00): 18080; another process listens on them
  ```

- After it starts nginx, the script connects to each port every 0.1
  seconds until every port has accepted one connection, and prints the time
  that took, counted from the start of the script, right after nginx was
  started:

  ```text
  wait_for_listen: nginx (pid 1234) accepted connections on all 33 ports after 0.21 seconds (limit 60.00)
  ```

  It fails when the nginx process ends first, or when `NGINX_HEATTIME`
  seconds pass, and names the ports that still refused connections:

  ```text
  wait_for_listen: nginx (pid 1234) ended after 0.47 seconds, before it accepted connections on 33 of 33 ports: 18080, 18081, ...; see its output above and logs/error.log
  wait_for_listen: nginx (pid 1234) did not accept connections within 60.00 seconds (NGINX_HEATTIME) on 33 of 33 ports: 18080, 18081, ...
  ```

The ports are those of every `listen` directive in `test/conf/nginx.conf`
and `test/conf/conf.d/*.conf`, in the copy that "Ports" below describes,
with `TEST_SH_PORT_OFFSET` applied: the `http {}` servers (57 ports on `next` as of
2026-10-30). nginx opens all its listening sockets in one loop
(`ngx_open_listening_sockets()`) after it has read the whole configuration,
so one port would almost always show that the others are open. Each port
costs one connection of well under a millisecond, though, and checking every
one leaves no gap between the first socket and the last, and also catches a
fragment of `conf.d` that did not reach the installed configuration. The
`stream {}` ports (`test/conf/nginx.stream.conf` and
`test/conf/conf.d/stream/`) are left out: a connection to a stream server
runs that server's session code, such as the `Nginx::Stream::Async.sleep
3000` of the 12352 server, and the cases read what that code writes to
`error.log`. nginx opens the stream sockets in the same loop, right after
those of `http {}`, and the first test that connects to a stream port
runs after many HTTP tests of `test/t/ngx_mruby.rb` have passed. The ports that
`Nginx::Server#add_listener` and `Nginx::Stream.add_listener` add are opened
in the same loop as well, and are not checked.

`NGINX_HEATTIME` is the upper bound, in seconds, of each of the two waits,
and of the waits of `test/t/cases/_workers.rb` and of a connection of
`test/t/cases/_tcp_client.rb` (`tcp_client` of the case files). The default
is 60. CI sets 180 for the cells under valgrind, where the request with
512000 digits of `test/t/cases/number_strings.rb` took from 45 to 85 seconds
on the x86-64 runners (the nightly runs of 2026-12-25). Each wait ends as soon
as nginx listens or answers, so a higher value costs time only in a run that
fails. A command that sets a lower one, such as
`NGINX_RUNNER=valgrind NGINX_HEATTIME=10 sh test.sh`, fails at 10 seconds when
nginx is not listening by then, where a first request sent at that time would
have been refused (`Errno::ECONNREFUSED`), and also when one request takes
longer than that, as in `number_strings.rb` under valgrind.

The default rests on these measurements. On 2026-10-19, the test nginx
built from `master` at 03aad7031 (nginx 1.31.6, static module) was started
the way `test.sh` starts it, in a container of Ubuntu 22.04 on an aarch64
host with 11 CPUs whose load average was about 15 from other builds, and
the script above measured the time until all ports accepted connections:

- `NGINX_RUNNER=exec`, 10 starts: 0.10 to 0.11 seconds each, that is, every
  port accepted on the second round of attempts (the script tries every 0.1
  seconds);
- `NGINX_RUNNER=valgrind` (valgrind 3.18.1), 5 starts: 2.27 to 2.61 seconds.

In CI, a cell under valgrind (nginx 1.28.3 on an x86_64 runner) was still
reading the configuration 10 seconds after the start: valgrind's report at
the SIGTERM of `test.sh` shows nginx inside `ngx_conf_parse()`
([the run](https://github.com/matsumotory/ngx_mruby/actions/runs/37181065564),
reported in
[#564](https://github.com/matsumotory/ngx_mruby/pull/564#issuecomment-5977252444)).
The time is longer on a loaded CI runner, under valgrind (here more than 20
times the time without it), with the sanitizer build (not measured here) and
with more configuration to read. 60 seconds is 6 times the 10 seconds of
that CI run and about 23 times the slowest start under valgrind above.

The upper bound can create these races:

- A start slower than the bound fails the run although nginx would have
  started. Raise `NGINX_HEATTIME` for slower setups; the wait still ends as
  soon as nginx listens, so a higher bound costs time only when nginx hangs
  without ending (an nginx that exits is reported at once).
- A listening socket is not yet a running handler. The kernel accepts a
  connection as soon as nginx listens, and the test nginx is a single
  process (`master_process off`) that runs the `init_worker` hooks before it
  reads any connection. The first request then waits in the socket's backlog
  until nginx reads it; the test client (`SimpleHttp` of `test/t/client.rb`)
  reads without a timeout, so it waits too.
- nginx later reads each probe connection of the wait, finds it closed
  without a request, and closes it. No handler runs for it, and nginx writes
  only `debug` lines about it to `error.log`.

### Stopping nginx

`test.sh` stops only the nginx processes that it started, by their pid. It
never signals a process by its name (`killall`, `pkill`), so the nginx
processes of other checkouts, of the soak test, of nginx-tests and of other
users keep running. Two runs of `test.sh` on one machine need different
ports ("Ports" below); with the same ports, the second run fails in the
wait before the start, as "Waiting for nginx to listen" above shows.

- When `test.sh` exits, after the last case, after a failure, or on SIGHUP,
  SIGINT or SIGTERM, it stops the test nginx with SIGTERM and waits until the
  process has ended. It then prints how long that took and the exit status
  of nginx; the status does not change the exit status of `test.sh`:

  ```text
  test.sh: nginx (pid 374) ended within about 0.1 seconds of the first SIGTERM; SIGTERM sent 1 times
  test.sh: nginx (pid 374) exit status 0
  ```

  The shell runs the trap of a signal only after the command that runs at
  that moment has ended, such as the wait for nginx, `test/t/ngx_mruby.rb`
  or the current case file, so the stop starts then. A shell that is not
  interactive also starts a command run with `&` with SIGINT ignored, so
  `sh test.sh &` does not stop on SIGINT; send SIGTERM instead.

- Before each signal, `test.sh` checks that the pid still runs
  `build/nginx/sbin/nginx` of this checkout: its command line, from `ps -ww
  -o args=`, contains that absolute path, also under valgrind. The shell
  collects a background process that has ended, so after a crash of nginx
  its pid may belong to another process by the time of the stop. Such a pid
  counts as ended and gets no signal:

  ```text
  test.sh: nginx (pid 374) had ended before the stop; no signal sent
  ```

- Before it starts nginx, `test.sh` reads `build/nginx/logs/nginx.pid`
  (`build_dynamic/...` for `BUILD_DYNAMIC_MODULE`). When an earlier run was
  killed before it could stop its nginx, that nginx still runs and the file
  names it. `test.sh` stops it in the same way if the process runs
  `build/nginx/sbin/nginx` of this checkout, by the check above, and leaves
  any other process alone:

  ```text
  test.sh: stopping the nginx (pid 7) that an earlier run left running
  test.sh: logs/nginx.pid names pid 7, which does not run /path/to/build/nginx/sbin/nginx; left running
  ```

The test nginx is a single process (`master_process off`). It checks for a
signal only after it has handled its events, in the loop of
`ngx_single_process_cycle()`: the signal handler sets `ngx_terminate`, and
the loop exits once `ngx_process_events_and_timers()` returns. A SIGTERM
that arrives after that check and before the next `epoll_wait()` does not
interrupt the wait, and with no timer and no connection, `epoll_wait()`
waits without a time limit. nginx then logs `signal 15 (SIGTERM) received`
and keeps running. A master process does not have this gap: it waits for
signals with `sigsuspend()`, and while its workers still run after a
SIGTERM, it sends them the command to terminate again, over the socket pair
of each worker that the worker's event loop watches (SIGTERM only where that
write fails), with a delay that starts at 50 milliseconds and doubles, and
it sends SIGKILL once the delay exceeds one second, about 1.6 seconds after
the first signal (`ngx_master_process_cycle()`). `test.sh` does the same for
the single process with the signal: it sends SIGTERM again 1, 3, 7, 15 and
31 seconds after the first one while the process still runs, and a SIGTERM
that arrives during `epoll_wait()` ends the wait. It waits longer than the
master before SIGKILL because the test nginx may run under valgrind, which
checks for leaks at the exit, and SIGKILL would lose that report. After
`NGINX_STOPTIME` seconds (default 60) it sends SIGKILL, prints

```text
test.sh: nginx (pid 374) did not end within 60 seconds (NGINX_STOPTIME) after 6 SIGTERM; sent SIGKILL
```

and exits 1. `test.sh` counts these times in rounds of `sleep 0.1` and a
`ps`, so the real times are somewhat longer than the printed ones. The
second nginx of `test/t/cases/_second_instance.rb`, also a single process,
is stopped with SIGQUIT, sent again in the same way.

How often a run hits the gap was measured on 2026-10-29, with the test
nginx built from `next` at `c9c49023e` (nginx 1.31.6, static module), started
as `test.sh` starts it, in a container of Ubuntu 22.04 on an aarch64 host
with 11 CPUs:

- 800 starts of the test nginx, each followed by one SIGTERM: 400 right after
  the response to one request, and 400 at 0 to 20 milliseconds after three
  requests were sent. nginx ended after the one SIGTERM every time. The gap
  lasts from the check of `ngx_terminate` to the call of `epoll_wait()`, a
  debug log line and a lookup of the timer tree, so a loop of this size does
  not find it.
- gdb attached to the test nginx, waited until nginx had closed the
  connection of a request, stopped it at the next call of
  `ngx_epoll_process_events()`, with no event and no timer left
  (`timer=-1`), and delivered SIGTERM there. nginx logged `signal 15
  (SIGTERM) received from ..., exiting` and then `epoll timer: -1`, and
  still ran 10 seconds later. A second SIGTERM ended it within 0.1 seconds.
  This is the state of the run of `test.sh` at `7926f72`
  ([#600](https://github.com/matsumotory/ngx_mruby/pull/600)), where nginx
  logged the SIGTERM and stayed in `epoll_wait()` for 20 minutes.

### Ports

The ports of the suite are the numbers from 12345 to 12399 and from 18080
to 18399: the `listen` directives of `test/conf/`, the addresses of
`add_listener`, the second nginx of `test/t/cases/_second_instance.rb`
(18116, 12357, and 12385 to 12388), the nginx of `test/t/cases/config_hooks.rb` (18158), the
`nginx -t` of `test/t/cases/stream_duplicate_hooks.rb` (12398), the
nginx with several workers of `test/t/cases/_workers.rb` (18180, 18181,
18185, 18288, 18289, 18302, 18369, 12357, 12379 and 12393, in `test/conf/workers/`), the independent UDP
session helpers `_udp_wait_session.rb` and `_udp_wait_reload.rb`
(12393-12396, including their upstreams; they finish before the workers case starts), the
mock LLM upstream of `test/t/cases/_agent_proxy_client.rb`, of
`test/t/cases/_agent_reference.rb` and of `test/t/cases/home_gateway.rb` (12372 and 12373), the MCP server of
`test/t/cases/home_gateway.rb` (18248), the raw SSE upstream of `test/t/cases/_event_filter_client.rb`
(18213), that of `test/t/cases/_event_change_client.rb` (18296), the raw
upstream of `test/t/cases/_body_reader_client.rb` (18232),
the OTLP receiver of `test/t/cases/_otel_receiver.py` (18229,
which `test.sh` starts with `TEST_SH_OTEL`; see [OpenTelemetry](#opentelemetry)),
the stream-only test of `test/t/ngx_mruby.rb` (12399), the UDP ports
18173, 18274, 18286, 18307, 18343 and 18355 of the HTTP/3 of `test/t/cases/http2_http3.rb`,
`test/t/cases/signature_http_message.rb`, `test/t/cases/event_change.rb`,
`test/t/cases/filter_stop.rb`, `test/t/cases/request_body_limit_http2_http3.rb`
and `test/t/cases/rack_env.rb` (the TCP ports of the
same numbers are those of their HTTP/1.1 and HTTP/2; see "HTTP/2 and HTTP/3"
below), the UDP port 18372 of the DNS server of
`test/t/cases/_upstream_resolve.rb`, and the
ports that the tests, the hook scripts and the expected outputs of
`test/html/` name. The upstream servers of `test/t/cases/_first_byte.rb` listen
on ports that the system chooses, above these ranges. `TEST_SH_PORT_OFFSET` (an integer, default 0) moves all
of them by the same amount, so that two checkouts can run `test.sh` at the
same time on one machine, each with its own offset:

```console
$ TEST_SH_PORT_OFFSET=1000 sh test.sh    # 13345 to 13399 and 19080 to 19399
```

Before it installs the configuration, `test.sh` runs
`test/t/cases/_stage.rb`, which copies `test/t`, `test/conf`, `test/html`,
`test/soak/mock_llm.rb` and `test/soak/http_client.rb` to
`build/nginx/harness/test/` (`build_dynamic/...` for
`BUILD_DYNAMIC_MODULE`). In every text file of the copy, each number of
those two ranges, written as five digits with no digit, letter or `_` next
to it, becomes the number plus the offset:

```text
stage: copied 164 files to /path/to/build/nginx/harness/test; 593 port numbers moved by 1000
```

`test.sh` then installs the configuration and the hook scripts from the copy,
waits for the ports of the copy, and runs `test/t/ngx_mruby.rb` and the case
files of the copy. The tests run the CRuby helpers of the copy through
`suite_path` (`test/t/cases/_prelude.rb`, and `test/t/ngx_mruby.rb` for its
own use), which joins a path of the suite to `TEST_SH_STAGE_DIR`, the
directory that `test.sh` sets. Without that variable, as when a case runs
outside `test.sh`, `suite_path` gives the path in the checkout. The tests
still run from the root of the checkout, because the configuration names
the hook scripts with paths relative to it (`build/nginx/html/<name>.rb`).
With an offset of 0, the copy is the same as the source.

The rule is textual, so a new test keeps to it:

- Write a port as five digits in one of the two ranges, and write a number
  in those ranges only where it is a port or a value that the test compares
  with a number of the same file set. `_stage.rb` fails, naming the file
  and the line, for such a number written with an underscore (`18_132`),
  which the rule would not see. A port built by arithmetic is moved only
  when its five-digit part is in the ranges: `18110 + 1` becomes
  `19110 + 1` with an offset of 1000, but `18000 + 110` and a port built
  from strings stay as they are, so write the number out.
- One number in the ranges is not a port: `test/conf/conf.d/20-filter-connection.conf`
  outputs `f.output 12345`, and `test/t/cases/filter_connection.rb` compares
  the body with `'12345'` and its length with `'5'`. Both files are moved
  alike, so the case still checks that `Filter#output` converts an Integer
  with `to_s` into five bytes.
- The offset must keep every port between 10000 and 65535, so that every
  number stays five digits long (an offset from -2345 to 47136); `_stage.rb`
  fails otherwise. It must also keep the ports apart from those of other
  runs: the soak test (12360 to 12362, `SOAK_PORT_BASE`), the performance
  comparison (12370 to 12372, `PERF_PORT_BASE`) and nginx-tests (8000 to
  8999). With offset 0, `test.sh` and the performance comparison both use
  12372.

Two runs need two checkouts as well as two offsets: one build directory
holds one test nginx, its logs and its copy of the suite. The two offsets
must keep the ranges of the two runs apart. The range from 18080 to 18399
has 320 numbers, so the offsets differ by 320 or more. The range from 12345
to 12399 of one run lands on the range from 18080 to 18399 of the other
when the difference of the offsets is from 5681 (18080 - 12399) to 6054
(18399 - 12345), with either sign, so the difference is not in that
interval. With an offset above 14368 (32767 - 18399), the ports of 18080 to
18399 reach the default ephemeral range of Linux (32768 to 60999), where a
client socket can take a port before nginx binds it. The offsets 0 and 1000
of the example meet all three conditions.

### Several workers and reloads

The test nginx of `test.sh` is a single process (`master_process off`), so
it cannot show what happens with several workers or across a reload. A case
that needs that runs `test/t/cases/_workers.rb` with CRuby through the
prelude helper `workers_nginx(mode)`, as other cases run
`_second_instance.rb`. The helper starts an nginx of its own with
`daemon off`, `master_process on` and several workers, drives it, stops
it, and prints `key=value` lines, which `workers_nginx` returns as a Hash
of each key to the Array of its values; the case asserts on them. The
other cases keep the single process, and the test nginx of `test.sh` does
not change. `test/t/cases/workers.rb` has the first three modes of the
table, `test/t/cases/shared_dict.rb` the mode `shared_dict`,
`test/t/cases/upstream_first_byte_timeout.rb` the mode `first_byte`,
`test/t/cases/agent_reference.rb` the mode `agent_reference`,
`test/t/cases/mcp_gateway.rb` the mode `mcp_limit`,
`test/t/cases/mcp_pin_workers.rb` the mode `mcp_pin`,
`test/t/cases/signature.rb` the mode `signature`,
`test/t/cases/signature_remote_keys.rb` the mode `remote_keys`,
`test/t/cases/content_length_no_filter.rb` the mode `content_length`,
`test/t/cases/failed_reload.rb` the mode `failed_reload`,
`test/t/cases/upstream_keepalive_exiting.rb` the mode `upstream_exiting`, and
`test/t/cases/stream_init_reload.rb` the mode `stream_init`:

| Mode | Configuration | Workers | Ports | What the case asserts |
|---|---|---|---|---|
| `isolation` | `test/conf/workers/isolation.conf` | 4 | 18180 | Requests to `/worker`, one per connection, until every worker has answered at least twice (at most 200). Each answer is `200` with the pid of its worker (`Nginx::Var#pid`), a pid of one of the four workers, and the count of each handler of the location (`mruby_set_code`, the rewrite, access and content handlers) in a global variable of the state: in the answers of one worker the counts go 1, 2, 3, ..., the same for the four handlers, so each worker has an mrb_state of its own that its requests share. Every worker answered. |
| `reload` | `test/conf/workers/reload.conf` | 2 | 18181, stream 12379 | A request to `/sleep` and a stream session start, whose handlers sleep (`Nginx::Async.sleep`, `Nginx::Stream::Async.sleep`) until the file `release` exists. The helper writes the configuration of generation 2 and a new `script.rb` (read with `mruby_content_handler ... cache`), and sends SIGHUP to the pid of the pid file. `/generation` then answers for generation 2 from a new worker, while both sleeps are still in flight, every old worker has logged `gracefully shutting down`, and the workers that hold the sleeps still run (an old worker without a sleep in flight may have ended). `/script` then answers with the new script from a new worker: it is read after the old workers have logged that they shut down, because until then an old worker may still accept a connection and answer with the script that it cached. After `release`, the old workers answer with generation 1 (`200` with the pid of the worker that started the sleep, and `stream generation 1`), each after its `gracefully shutting down` in the error log, and then end. Generation 2 answers on both protocols from two new workers. |
| `shutdown` | `test/conf/workers/shutdown.conf` | 1 | 18185, stream 12393 | `worker_shutdown_timeout 1s`. A request to `/sleep` and a stream session start, whose handlers sleep for up to 10 seconds (`Nginx::Async.sleep`, `Nginx::Stream::Async.sleep`). The helper sends SIGHUP and waits until the old worker has ended: it ends less than 5 seconds after the reload, when the timeout has made nginx set `c->close` on the session and call its read handler, which ends the wait and the session. The session gets no bytes (the `return` of the server does not run), and the code logged that it started once and never that it resumed. nginx terminated the request: it gets no bytes, and its handler never logged that it resumed. |
| `shared_dict` | `test/conf/workers/shared_dict.conf` | 4 | 18180, 18181 | 400 requests to `/incr`, eight at a time, each of which adds 1 to a key of a shared dictionary 200 times and to another once: the sums are 80000 and 400, and no two requests got the same count. Without the mutex of the zone, the case failed in three runs of three. 32 requests to `/add`, eight at a time, each call `add` for the same 200 keys: together they add 200 entries. 64 requests to `/lengths`, eight at a time, set a value whose length changes between 100 and 20000 bytes and `get` it 300 times each: every value that they get is one of those that were set. With a `get` that does not look the entry up once more when the value has grown since its first lookup, the case failed in five runs of five. Every worker reads the key that one worker wrote; the SSL handshake handler and the hooks `mruby_init_worker` and `mruby_exit_worker` add to keys of their own. The reload gives one dictionary another size and another one `evict`: the entries of the first one are kept, the second one is empty, and the third one, which was full and raised, removes entries instead. Its ports are those of `isolation` and `reload`: the cases run one after another. |
| `first_byte` | `test/conf/workers/first_byte.conf` | 1 | 18180, 18181, 18185 | `mruby_upstream_first_byte_timeout` in front of upstream servers that `test/t/cases/_first_byte.rb` runs on free ports (the configuration has `__A__` and the like in their place): HTTP servers that answer late, in parts or never, a server that reads and never writes, and a listening socket with a full queue. About 50 requests run at the same time, so that the waits of 1 second (the deadline) and of 3.5 seconds (the waits without one) add up to about 9 seconds. The case asserts on the status, the body, `$upstream_status`, `$upstream_addr` and the seconds of each, and on the lines of the log. The lower bounds of the seconds say that a time does not end early. The upper bound, 20 seconds, only tells a 504 of the deadline from a 504 of nginx's own timeouts (30 seconds), so that a slow machine does not reach it. A request whose address comes from a variable fills the cache, and the next one is answered from it. Then a client goes away while nginx waits, nginx reloads while a request waits that its upstream answers after the reload, and it stops with SIGQUIT while a request waits. The requests are logged at the level `info` in `http.log` of the prefix, not in the error log of the mode, because nginx logs each attempt that it gives up at the level `error`. |
| `agent_reference` | `test/conf/workers/agent_reference.conf` | 2 | 18180, 18185 | The reference agent proxy of `examples/agent-proxy/`: `test/t/cases/_agent_reference.rb` puts the `http {}` block of the example's `nginx.conf` into the configuration (the paths of `proxy.rb` and `tables.rb`, the access log in the prefix, the mock providers of `test/soak/mock_llm.rb` on 12372 and 12373, `listen 127.0.0.1:18180` with the TLS server name of the README's "Real providers" and a header with the pid of the worker); each replaced text must be in the block once. The requests of providers b and c go over https to a TLS server of the configuration on 18185, which adds the server name, the `Host` and the path that it got to the response and passes the request to the mock on 12373. The case compares the model lists of two keys, Messages and Responses streams byte for byte with the credential of each provider, a 529 with a body of 2 MB sent on to provider c, an error of the provider passed on unchanged, the proxy's own 400, 401, 403, 404 and 405 in the error format of each API, the 405 with `Allow: POST`, and the access log line of each request field by field. Streams of both APIs carry the tokens of prompt caching (`x-mock-cache-*`), and the log line has their count and price. A request that accepts gzip and asks the mock to compress (`x-mock-gzip: on`) arrives uncompressed, because the proxy clears `accept-encoding` (the mock reports `identity`), and is charged. Two requests have a path that nginx normalizes to the path of the API (`/v1/files/file_1/../../messages` and `/v1/organizations%2F..%2Fresponses`); the provider gets the normalized path, with the query as the client wrote it. A request without `X-Request-Id` gets the id that nginx generates in its log line. A key with the models, the budgets and the credentials of `trial` uses up its budget with a Responses stream, sent with its own credential for provider b and with tokens written to the cache for both lifetimes (`cache_write_tokens_details`), and its next Messages request gets 429. Answers without a stream are charged by their usage, on both APIs, with the tokens of prompt caching and after a 529, and by an estimate when the proxy cannot read the usage: an answer above 4 MB (`x-mock-text-bytes`), a compressed one (`x-mock-gzip: always`), and one that the client leaves after 100 bytes or before its header (`x-mock-hold-bytes`). A stream whose last event has no usage (`x-mock-terminal: failed`) is charged by its events, and a compressed one by its size. One answer uses up the budget of a key. A request with the field `safeguards` and its value of `anthropic-beta` reaches the provider byte for byte, and `safeguard_results` in its answer the client, in a stream, without one, and through an event filter with `change` that changes other events (a second server of the configuration, `change.test`). A request of the Responses API with `"background": true` gets 400 and does not reach the provider. A key over its budget gets 429 with `retry-after` from both workers: the requests go in rounds of 8 at the same time until both workers have answered, at most 25 rounds. The proxy charges a stream in its log handler, after the last byte has gone to the client, so the script sends the request that follows a stream that uses up a budget only once the access log has the line of that stream, which nginx writes after the log handler (at most `NGINX_HEATTIME` seconds, 60 by default). |
| `mcp_limit` | `test/conf/workers/mcp_limit.conf` | 4 | 18180 | `Nginx::MCP::Limit` with 10 calls per principal and tool in each hour, counted in a shared dictionary. `test/t/cases/_mcp_limit.rb` sends 40 `tools/call` requests of one principal to one tool, eight at a time, each on a connection of its own (`reuseport`). The case asserts that 10 answer 200 and 30 answer 429 with `RateLimit-Policy: "mcp";q=10;w=3600`, that the answers came from more than one worker, and on the stop, the error log and the reports of the sanitizers and valgrind. When the requests ran across the end of an hour, the helper sends them again once, with another principal. |
| `mcp_pin` | `test/conf/workers/mcp_pin.conf` | 4 | 18180 | `Nginx::MCP::Pin`, whose records the workers share in a dictionary. `test/t/cases/_mcp_pin.rb` runs the stand-in of the servers on a free port, which keeps the answers of `tools/list` until all the requests sent at once have arrived, so that the workers read tools without a record at the same time. Four requests at once of each of 20 servers with 30 tools, with a `max_size` for these records and for no more: a call of each tool then answers 200. Two requests at once of each of 20 other servers, whose two answers have other descriptions of the same 30 tools: a call of each of these tools answers 403. Two requests at once of each of 20 servers, whose answers come up to 90 ms apart: in the first, the record of each tool is larger than the `max_size`, and in the second it has room; a call of each of these tools answers 403 as well. After 10 seconds no further server of the same kind starts once two workers have answered, so that the mode runs with one or a few of each under valgrind. |
| `signature` | `test/conf/workers/signature.conf` | 2 | 18288, stream 18289 | `Nginx::Signature::JWT` with the keys of a file that `mruby_init` and `mruby_stream_init` read once, in the master. `test/t/cases/_signature_workers.rb` makes two keys and their tokens with the `openssl` command, writes the first key into the file and starts nginx. 40 requests with a token of the first key, each on a connection of its own (`reuseport`), are accepted by both workers; a request without a token and one with a token of the second key get 401. A stream session accepts the first token and refuses the same one with another signature and that of the second key. Then the file gets the second key instead of the first, and nginx reloads: once the old workers have ended, the second token is accepted and the first refused, on both protocols. |
| `remote_keys` | `test/conf/workers/remote_keys.conf` | 2 | 18180, 18181 | `Nginx::Signature::RemoteKeys`, whose set the workers share in a dictionary. `test/t/cases/_remote_keys_workers.rb` makes two keys and their tokens with the `openssl` command, and a key server on 18181 answers the set of a file after half a second and counts its requests. 20 requests at once, each on a connection of its own (`reuseport`), get 200 from both workers with one fetch. The key server adds the second key, and 20 requests at once with a token of it get 200 with one more fetch. After a reload, both new workers accept the token without a fetch. After a second reload with `max_age: 1`, a set that is older is fetched once and the token is accepted; then the key server withdraws the key, and both workers refuse the token after one more fetch. No step waits for `retry_after`: a location of the configuration ends it. |
| `content_length` | `test/conf/workers/content_length.conf` | 1 | 18302 | `Content-Length` set with `Nginx::Headers_out` in a configuration without an mruby output filter. Each request and a `GET /next` go over one connection, and the case asserts on the response and on what follows it. |
| `failed_reload` | `test/conf/workers/failed_reload.conf` | 1 | 18369 | The output filters of a worker that starts after a failed reload. The helper reloads nginx with five configurations, one after the other, that nginx cannot take: an unknown directive after an `http {}` block without an mruby output filter, the same with a header filter, two charsets without a `charset_map`, an `mruby_init_code` that raises, and a variable of `mruby_variable` that `map` defines. After each, it ends the worker, and the worker that the master starts in its place answers through the header filter, the body filter, the event filter and the body reader of the first configuration, a request with `Range` with 206, and a conditional one with 304. |
| `upstream_exiting` | `test/conf/workers/upstream_exiting.conf` | 1 | 18369 | `mruby_upstream_keepalive` in a worker that is ending. The helper is the upstream, on 18204. Two requests come to it on one connection. It answers the third one after SIGQUIT, once the worker has logged `gracefully shutting down`: the client gets the response, nginx closes the connection to the upstream, and the worker ends without an `open socket` line at the level `alert`. |
| `stream_init` | `test/conf/workers/stream_init.conf` | 1 | 18369, stream 12357 | An exception of `mruby_stream_init_code` in a reload. The helper reloads nginx with two configurations that nginx cannot take: one whose init code raises, and one with an unknown directive after the `stream {}` block. After each, it ends the worker, and a stream session of the worker that the master starts in its place gets the answer of the first configuration, whose code reads what the init code of that configuration left. `nginx -s reload` with a configuration that nginx takes follows. The init code has run once for each of the four configurations, and not in the process of `nginx -s reload`. |

The modes also assert on the end of the run: the stop gives `master
exited 0` with every worker of every generation ended, the error log has
no line at the level `error` or above (`error`, `crit`, `alert`, `emerg`;
the failed reloads of `failed_reload` and `stream_init` write one each),
no sanitizer line is in its logs, and under valgrind the `ERROR SUMMARY` of
the master and of every worker counts 0 errors.

What the helper does:

- It writes `build/nginx/workers/MODE/nginx.conf` (`build_dynamic/...`
  for `BUILD_DYNAMIC_MODULE`) from `test/conf/workers/MODE.conf` of the
  copy of the suite that `test.sh` runs, so `TEST_SH_PORT_OFFSET` has moved
  its ports ("Ports" above), with `daemon off`, `master_process on`,
  `worker_processes N`, `pid build/nginx/workers/MODE/nginx.pid`, `user
  root` when it runs as root (as in a container, where the workers would
  run as `nobody` otherwise), and, for a dynamic module build,
  `load_module` with an absolute path. `__PREFIX__` and `__GENERATION__`
  in the file become the prefix and the generation. The files are not in
  `conf.d/`, so the test nginx does not include them.
- It fails when a port of the mode already accepts connections, starts
  nginx under `NGINX_RUNNER` (when that is set and not `exec`), waits until
  the http ports accept connections and the master runs all its workers
  (`ps`: the processes whose parent is the master and that the error log names
  as workers; with `proxy_cache_path`, the cache manager and the cache loader
  have the same parent), each wait bounded by `NGINX_HEATTIME` (default 60
  seconds). The stream ports are not probed:
  a connection to them runs their session code.
- The workers are told apart by their pid. `isolation.conf` listens with
  `reuseport`, so each worker has a listening socket of its own and the
  kernel spreads the connections over them by the client's address and
  port (Linux); without it one worker may take most connections.
- A reload rewrites the configuration and sends SIGHUP to the master,
  the pid in the pid file when that is the process the helper started. The helper waits for what it then asserts, never for a fixed
  time: the new answer, and the line `gracefully shutting down` of each old
  worker. A handler that should still be in flight across the reload waits
  for a file that the helper writes afterwards, so it is in flight however
  long the reload takes.
- It stops nginx with SIGTERM to every worker and SIGQUIT to the master, the
  pid of the pid file when that is the process it started (otherwise the pid it
  started), and waits
  until the master has exited and every worker it saw, of every
  generation, has ended. The workers end at once, as after a SIGTERM to the
  master, and the master waits for them and exits. It does not get SIGTERM
  itself, after which it sends SIGKILL to a worker that has not ended about 1.6
  seconds later ("Stopping nginx" above): the check of LeakSanitizer at the
  exit of four workers takes longer on two CPUs, and a worker that is killed
  leaves no report. The master waits for
  signals with `sigsuspend()`, so it has none of the gap of the single
  process that "Stopping nginx" above describes, and one SIGQUIT is
  enough; its command to shut down also wakes a worker that did not see its
  SIGTERM. After `NGINX_HEATTIME` seconds, the master and the workers that
  still run get SIGKILL. The stop of the test nginx by `test.sh` does not
  change.
- The error log of the master and its workers is
  `build/nginx/logs/workers_MODE.error.log`, at the level `notice`, and the
  standard output and error of the master go to
  `build/nginx/logs/workers_MODE.stderr.log`. CI's step "Check for
  sanitizer reports" reads both, as the other `*.log` files of
  `build/nginx/logs/`. Under valgrind, each worker is a fork of the master
  that valgrind follows, so with `%p` in `--log-file` each process writes a
  log of its own; the helper reads the `ERROR SUMMARY` of the master and
  of each worker, and CI's step "Check the valgrind reports" reads the same
  logs.

To add a case: add a mode to `MODES` in `_workers.rb` (the number of
workers and the ports, and the number of connections when 64 are too few), its configuration as `test/conf/workers/MODE.conf`
on free ports of the two ranges ("Ports" above), a function that drives it
and prints what it sees, and the assertions on those values to a case
file. Print the responses and the order of the log lines, not a verdict of
the helper, so that the case asserts on the real answers.

The cases run in every cell that runs the suite, so they are kept short. On
2026-11-01, with the build of `next` at `bf1b742b7` and this case (nginx
1.31.8, static module) in a container of Ubuntu 22.04 on an aarch64 host
with 11 CPUs, `test/t/cases/workers.rb` took 0.87 to 0.91 seconds in 5 runs
without valgrind (the mode `isolation` about 0.15 seconds with 10 to 15
requests, the mode `reload` 0.37 to 0.42 seconds), and 5.1 seconds of the
141 seconds of `test.sh` (from the build to the end) under valgrind with
the options of CI, where each of the 10 processes of the two nginx writes
its leak report when it exits.

### HTTP/2 and HTTP/3

HTTP/2 and HTTP/3 give nginx a request in frames, not in a request line and
header lines: nginx's code for each version reads the headers and the
request body, and writes the response through output filters of its own.
`test/t/cases/http2_http3.rb` sends the same requests over HTTP/1.1,
HTTP/2 and HTTP/3 to one server and expects the same response from
ngx_mruby for each version.

nginx. `test.sh` adds `--with-http_v2_module` and `--with-http_v3_module`
to the configure options of nginx (`NGINX_DEFAULT_OPT`), in every build
of the suite, the cells of CI included. The `http2` directive needs nginx
1.25.1 or later and the http3 module nginx 1.25.0 or later; `next` builds
nginx 1.30 and 1.31. The http3 module needs OpenSSL 1.1.1 or later
([ngx_http_v3_module](https://nginx.org/en/docs/http/ngx_http_v3_module.html)).
With an OpenSSL older than 3.5.1, nginx uses its OpenSSL compatibility
layer for QUIC, which does not support early data (0-RTT)
([QUIC and HTTP/3](https://nginx.org/en/docs/quic.html)). The OpenSSL of
Ubuntu 22.04 (3.0.2, the docker forms of this file) takes that layer; the
cells of CI build OpenSSL 3.5.10, or 4.1.1 in one cell of the full
matrix, and do not. The case sends no early data, so both
builds run the same requests. A build directory that was configured
before these options keeps its old configuration: remove
`build/nginx-X.Y.Z/objs/Makefile` and run `test.sh` without
`ONLY_BUILD_NGX_MRUBY` ([Testing](#testing)). After the install,
`test.sh` reads the configure options from `nginx -V`, and when one of the
two modules is missing it stops with a line that names that file.

The clients. `HttpVersions` in `test/t/client.rb` sends one request over
HTTPS on a connection of its own, and returns the status, the headers, the
body and the version that answered:

- HTTP/1.1 and HTTP/2 go through `curl` (`--http1.1`, `--http2`), which
  chooses the version with ALPN and needs HTTP/2 support (`HTTP2` in the
  `Features` of `curl --version`). The curl of Ubuntu 22.04 and of the
  runner (7.81.0, with nghttp2) and `/usr/bin/curl` of macOS have it.
- HTTP/3 goes through `test/t/cases/_h3_client.py`, which `python3` (3.10
  or later) runs with [aioquic](https://github.com/aiortc/aioquic).
  `test.sh` installs aioquic and the packages that it needs with `python3
  -m pip install --only-binary :all: --require-hashes --target
  build/h3client -r test/h3/requirements.txt` (`build_dynamic/h3client` for
  `BUILD_DYNAMIC_MODULE`), before it starts nginx, and installs them again
  when `test/h3/requirements.txt` changes. The first run therefore needs
  pip (`python3-pip` on Ubuntu) and access to PyPI, as it needs access to
  nginx.org and GitHub. Without `python3`, with a Python older than 3.10
  (the `/usr/bin/python3` of macOS is 3.9) or without pip, `test.sh` stops
  before the install with one line that says which is missing; it does
  not skip the HTTP/3 case. pip checks every file against its sha256 in
  `test/h3/requirements.txt`, and takes wheels only (`--only-binary`): a
  build from an sdist would install build tools whose hashes nobody
  checks, and would need a C compiler and Rust. PyPI has wheels of these
  versions for Linux on x86-64 and arm64 (glibc 2.28 or later, or musl
  1.2) and for macOS on arm64 (11 or later); on other machines (FreeBSD,
  NetBSD, a Mac with an Intel CPU, for which cryptography 50.0.2 has no
  wheel) pip stops with `No matching distribution found`. In a container of
  Ubuntu 22.04 on an arm64 Mac, the install took about 5 seconds on
  2026-11-26.

  `test/h3/requirements.in` pins the version of each package, and `python3
  test/h3/lock.py` writes `test/h3/requirements.txt` from it with the
  hashes of every file that PyPI has for those versions. aioquic 1.3.0 is
  the newest release with wheels for Python 3.10, the Python of Ubuntu
  22.04, among the releases older than the seven days that Dependabot
  waits for (`.github/dependabot.yml`): 1.4.0 to 1.9.0 require Python
  3.11. Dependabot does not update these files; a change of a version is
  a pull request that runs `lock.py` and the suite.

  curl could send HTTP/3 too, but the curl of Ubuntu 22.04 and of the
  runner is built without it (no `HTTP3` in its `Features`): a curl with
  HTTP/3 would have to be built in each cell with ngtcp2 and nghttp3, or
  come from a container image. `/opt/homebrew/bin/curl` of Homebrew has
  HTTP/3, but one client for every machine keeps the results comparable.

The case. `test/conf/conf.d/78-http2-http3.conf` has one server on port
18173, over TCP (TLS, `http2 on`, so that ALPN chooses HTTP/1.1 or HTTP/2)
and over UDP (`listen 18173 quic`, HTTP/3). `test.sh` waits only for the
TCP ports ([Waiting for nginx to listen](#waiting-for-nginx-to-listen)), so
a `quic` listen takes the number of a TCP listen of the same server. On
`master`, 18173 belongs to the auto-ssl case, which `next` does not have,
and this case is only on `next`. For each request, the case first checks
that the response came with the version that the request asked for, so
that a fallback to another version fails instead of passing unseen, and
then the values that every version must give:

| Path | What ngx_mruby does |
|---|---|
| `/protocol` | `$server_protocol` (`HTTP/1.1`, `HTTP/2.0`, `HTTP/3.0`) |
| `/content` | A content handler sets the status (201), the Content-Type, a header and a body in two `Nginx.rputs` |
| `/headers_in` | `Nginx::Headers_in` reads a header of the request, adds one and deletes one, and reads the Host header, which gives what `$http_host` gives: the host over HTTP/1.1 and HTTP/2, and `nil` over HTTP/3, where nginx takes `:authority` for `$host` and adds no Host header |
| `/headers_out` | `Nginx::Headers_out` sets, replaces and deletes headers, and sets the Content-Type and a relative Location, which nginx makes absolute |
| `/precondition/...` | The 412 of nginx for a request whose precondition fails is the same for a handler that writes a body, one that writes none, an access handler and a static file |
| `/body` | A content handler reads the request body and writes it back: 10 bytes, and 100,000 bytes, which arrive in several reads or frames. `Nginx::Request#body` is nginx's `$request_body`, which is empty for a body in a temporary file, with every version, so the location has a `client_body_buffer_size` of 128k |
| `/filter` | A header filter and a body filter change the output of a content handler |
| `/sleep` | `Nginx::Async.sleep` in a content handler |
| `/sub_request` | `Nginx::Async::HTTP.sub_request` from a content handler |
| `/handshake` | The SSL handshake handler of the server ran once for the connection of each request, with the server name of the client and TLS 1.3 |

Not covered: early data (0-RTT), Encrypted Client Hello (the other half of
the item "Confirm HTTP/3 and ECH paths call the SSL handshake handler" of
`docs/proposals/v3-plan.md`: nginx's `ssl_ech_file` needs OpenSSL 4.0
or later, which only the cell of the full matrix with OpenSSL 4.1.1 builds; the
other cells have 3.5.10 and the docker forms of this file 3.0.2), and HTTP/3 with several workers, where nginx
needs `reuseport` on the `quic` listen.

### OpenTelemetry

`test/t/cases/guide_observability.rb` runs the sample of the
observability guide ([docs/guides/observability.md](../guides/observability.md)):
nginx's [`ngx_otel_module`](https://nginx.org/en/docs/ngx_otel_module.html)
exports the span of a request whose usage an mruby log handler assigned to
the variables of its span attributes, and the case compares the span that
an OTLP receiver got. The module is not part of ngx_mruby, so `test.sh`
builds it and runs the case only with `TEST_SH_OTEL=1`:

```console
$ TEST_SH_OTEL=1 sh test.sh
$ TEST_SH_OTEL=1 BUILD_DYNAMIC_MODULE=1 sh test.sh   # the configuration of the cell of CI
```

The module. `test.sh` fetches
[nginx/nginx-otel](https://github.com/nginx/nginx-otel) at the commit
`NGX_OTEL_COMMIT` of `test.sh` into `build/nginx-otel/src`
(`build_dynamic/...` for `BUILD_DYNAMIC_MODULE`), runs `cmake
-DNGX_OTEL_NGINX_BUILD_DIR=` with the `objs` directory of the nginx that it
built, builds the target `ngx_otel_module`, and copies
`ngx_otel_module.so` into `modules/` of the installed nginx. A module built
against the `objs` of the same configure has the module signature of that
nginx, so the static build loads it too, without `--with-compat`. The
pinned commit pins gRPC v1.49.4 and opentelemetry-cpp v1.23.0, which CMake
fetches into `build/nginx-otel/build/_deps` the first time (about 630 MB);
later runs build again from those sources
(`FETCHCONTENT_UPDATES_DISCONNECTED`), so that an nginx configured again
gets a module built against its new `objs`. The build needs CMake 3.16.3
or later, a C++ compiler, `pkg-config`, the c-ares headers
(`libc-ares-dev`; gRPC is built with the c-ares and the OpenSSL of the
system) and the OpenSSL of nginx. It has two limits:

- gRPC v1.49.4 does not build with OpenSSL 4.1.1, so the case does not run
  with OpenSSL 4.
- With `--with-openssl-src`, nginx links the OpenSSL that it built, and the
  module the OpenSSL of the system: two OpenSSL libraries would load into
  one process. The case runs only against the OpenSSL of the system.

`test.sh` stops with the output of cmake or make when the build fails;
with `TEST_SH_OTEL=1`, a missing module fails the run, and nothing is
skipped.

The receiver. `test/t/cases/_otel_receiver.py` is an OTLP/gRPC receiver
on [grpcio](https://pypi.org/project/grpcio/) and the generated code of
[opentelemetry-proto](https://pypi.org/project/opentelemetry-proto/). It
writes each span that it receives to
`build/nginx/logs/otel_spans.jsonl` as one JSON line. `test.sh` installs
its packages, as it installs those of the HTTP/3 client ([HTTP/2 and
HTTP/3](#http2-and-http3)): `python3 -m pip install --only-binary :all:
--require-hashes --target build/otelreceiver -r test/otel/requirements.txt`,
again when the file changes. `test/otel/requirements.in` pins the versions,
and `python3 test/h3/lock.py test/otel` writes `requirements.txt` with the
hashes of every file that PyPI has for them. `test.sh` starts the receiver
on port 18229 before nginx, waits until it listens (up to
`NGINX_HEATTIME` seconds), and stops it by its pid when it exits; the
fragment exports every second (`interval 1s`), and the case waits for the
span of its trace up to 60 seconds, not for a fixed time.

The configuration. `test/conf/conf.d/101-guide-observability.conf` has
the `otel_exporter` of the `http` block and the server on port 18228. It
has directives of the module, so without `TEST_SH_OTEL` `test.sh` removes
it from the copy of the suite before it installs the configuration, and
the case prints that it did not run:

```text
guide_observability: not run, because TEST_SH_OTEL is not set ("OpenTelemetry" in docs/test/README.md)
```

With `TEST_SH_OTEL=1`, `test.sh` loads the module with `load_module
modules/ngx_otel_module.so;`, after the modules of ngx_mruby in the
dynamic build. The order does not change what the case checks: ngx_mruby
puts its log handlers at the front of the log phase, before the handler of
the module, which reads the span attributes at the end of the request.

What the case checks. One request goes through the event filter to the
stand-in of the model API of the event filter guide (port 18226). The
case checks that the client gets the four events unchanged and a
trace id in `X-Trace-Id` (`$otel_trace_id`), then waits for the span of
that trace and compares its name, the `service.name` of its resource, its
status and its `gen_ai.*` attributes (the operation, the provider, the two
models, the streaming mode and the two token counts) with
`test/html/guide_observability.expected`. The request has the header
`X-Mock-Cache-Read: 100`, for which the stand-in reports 100 input tokens
read from the cache beside its 25 `input_tokens`: the attribute has 125.
Six more requests send the message of `message_start` in the header
`X-Mock-Message`: without `input_tokens`, the attribute stays `-`, and a
value that cannot be read (the model twice, a cache count that is no
number) does not lose the ones that can.

In CI. The case runs only in the runs of the full matrix (the nightly
run, the check before a tag, the label `full-matrix` and "Run workflow"
without `base`), and there in one cell: nginx 1.30.9 with the dynamic
module and the installed OpenSSL 3.5.10, without `--with-openssl-src`. The
step "Install the build tools of ngx_otel_module" of `test.yml` installs
`cmake`, `pkg-config`, `libc-ares-dev` and `libre2-dev` in that cell, and
the step `script` sets `TEST_SH_OTEL`. The same cell is one of the four
standard cells of a pull request ([Which jobs a run starts](#which-jobs-a-run-starts)),
so the condition is the kind of run (`build` `full`) and the cell
together: the run of a pull request without the label does not run the
case. The reasons: the build fetches about 630 MB and adds minutes to
the cell (below), and the rules of CI run locally what can run locally.
In the nightly run with the input `valgrind`, that cell runs nginx under
valgrind with the module loaded, in the job of the part that has the case:
with `TEST_SH_PART`, `test.sh` does not build the module for a part without
it.

Locally. The author of a pull request runs the case before marking it
ready when the change touches one of these files, and quotes the run
under "How was this tested":

- `src/http/ngx_http_mruby_module.c` (the order of the log phase, and
  `mruby_variable`), `src/http/ngx_http_mruby_var.c` (`Nginx::Var`) and
  `src/http/ngx_http_mruby_event.c` (the event filter);
- `nginx_version`, and the versions of nginx in the matrix of `test.yml`;
- the files of the case: the part of `test.sh` under `TEST_SH_OTEL`,
  `test/otel/`, `test/t/cases/_otel_receiver.py`,
  `test/t/cases/guide_observability.rb`,
  `test/conf/conf.d/101-guide-observability.conf`, the scripts and the
  expected values of `test/html/guide_observability*`, and the steps of
  `test.yml` that run it.

On macOS, run it in a Linux container of Ubuntu 22.04 with OpenSSL 3.5.10
installed, as the cell of CI has it, on a copy of the tree:

```sh
D=$HOME/ngx_mruby-otel   # any directory outside the checkout
rm -rf "$D" && mkdir -p "$D" && git archive HEAD | tar -x -C "$D"
# The nginx of the cell, as the step "script" of test.yml writes it.
printf 'NGINX_SRC_MAJOR=1\nNGINX_SRC_MINOR=30\nNGINX_SRC_PATCH=9\nNGINX_SRC_VER=nginx-1.30.9\n' > "$D/nginx_version"
docker run --rm -v "$D:$D" -w "$D" ubuntu:22.04 sh -c 'apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y build-essential rake ruby bison git gperf wget ca-certificates curl zlib1g-dev libpcre3-dev python3-pip cmake pkg-config libc-ares-dev libre2-dev >/dev/null && (cd /tmp && curl -sSfL https://www.openssl.org/source/openssl-3.5.10.tar.gz | tar -xz && cd openssl-3.5.10 && ./config --prefix=/usr/local --libdir=lib --shared zlib -fPIC no-tests >/dev/null && make -j"$(nproc)" build_sw >/dev/null && make install_sw install_ssldirs >/dev/null && ldconfig /usr/local/lib) && TEST_SH_OTEL=1 BUILD_DYNAMIC_MODULE=1 NUM_THREADS_ENV=4 sh test.sh'
```

On 2026-12-09, in a Linux container of Ubuntu 22.04 on an arm64 Mac
(Docker Desktop, `NUM_THREADS_ENV=4` as in CI), the first build of the
module in a build directory took 211 seconds, the fetch of gRPC and
opentelemetry-cpp included; a later run of `test.sh` in the same build
directory built it in 4 seconds. The whole run of `test.sh` with the case,
after the first build, took 221 seconds.

With the OpenTelemetry Collector. The guide has a configuration of the
Collector and the output of a run with it. No CI job starts the Collector;
run this check when the configuration, the image or the attributes of the
guide change. In the `docker run` command above, write `--name ngx-otel`
after `--rm` and add ` && sleep infinity` after `sh test.sh`, so that the
container stays after the run. Then, in another terminal, start the
Collector of the guide in the network of that container, let nginx export
to its port, and send a request:

```sh
D=$HOME/ngx_mruby-otel   # the directory of the run above
G="$D/docs/guides/observability.md"
sed -n '/title="collector.yaml"/,/^```$/p' "$G" | sed '1d;$d' > "$D/collector.yaml"
docker run -d --name ngx-otelcol --network container:ngx-otel -v "$D/collector.yaml:/etc/otelcol/config.yaml:ro" "$(grep -o 'otel/opentelemetry-collector:[^ ]*' "$G")"
docker exec -w "$D" ngx-otel sh -c '
  sed -i "s/127.0.0.1:18229/127.0.0.1:4317/" build_dynamic/nginx/conf/conf.d/101-guide-observability.conf
  build_dynamic/nginx/sbin/nginx > /dev/null 2>&1 &
  curl -sS --retry 20 --retry-connrefused --retry-delay 1 -H "Content-Type: application/json" -H "X-Mock-Cache-Read: 100" -d "{\"model\":\"mock-claude-large\",\"stream\":true}" http://127.0.0.1:18228/v1/messages
  sleep 3'
docker logs ngx-otelcol 2>&1 | grep -A 34 'Span #0'
docker rm -f ngx-otelcol ngx-otel
```

The output has the attributes that the guide shows, with other ids and
times.

### valgrind in CI

The `build` matrix of `.github/workflows/test.yml` runs `test.sh` in each
cell. Which cells run nginx under valgrind depends on the run:

- In a run that starts the `build` matrix, every cell or the four
  standard cells ([Which jobs a run starts](#which-jobs-a-run-starts)),
  one cell runs nginx under valgrind:
  nginx 1.31.11, static module, without `--with-openssl-src` (the matrix
  gives it `VALGRIND_ON_EVERY_RUN`). It runs as three jobs,
  `build (1.31.11, valgrind, 1/3)`, `build (1.31.11, valgrind, 2/3)` and
  `build (1.31.11, valgrind, 3/3)`: the matrix gives each a `TEST_SH_PART`,
  and the three together run the whole suite ([Testing](#testing)). Each job
  checks its own valgrind logs, and `ci-ok` needs all three. The other cells
  without a sanitizer run nginx directly (`NGINX_RUNNER=exec`), and the
  sanitizer cell runs nginx built with AddressSanitizer and
  UndefinedBehaviorSanitizer (see the next section).
- A manual run of `test.yml` with the input `valgrind` runs every cell
  except the sanitizer cell under valgrind, and each of those as three jobs,
  as above (the cells run the same suite, so a cell in fewer jobs reaches the
  limit of the job as the cell of a pull request did). The sanitizer cell
  stays one job:

  ```console
  $ gh workflow run test.yml --ref next -f valgrind=true
  ```

- The nightly run: `.github/workflows/valgrind-nightly.yml` starts such a
  run of `test.yml` every day at 18:23 UTC (03:23 JST), waits for it, and
  fails when it fails. GitHub runs a schedule only from the workflow file
  on the default branch, `master`, so the copy of the file on `master`
  (#674) starts the runs on `master` and on `next`. Pull requests do not
  start it: a change of `test.yml` or `test/valgrind.supp` runs the cell
  under valgrind in its own run, and every cell under valgrind waits for
  the next night, or for "Run workflow" of `valgrind-nightly.yml` or of
  `test.yml` with `valgrind` on the branch. The run does not give the
  status check `ci-ok`: its job is named `ci-ok (valgrind)` ([Which jobs a
  run starts](#which-jobs-a-run-starts)).

Under valgrind, the time of a cell is mostly that of the suite, and grows with
it. On 2026-12-23, the cell took 59 minutes and 51 seconds of the 60 of
`timeout-minutes`, 54 of them for the case files (run
[51270130107](https://github.com/matsumotory/ngx_mruby/actions/runs/51270130107)),
and became two jobs. On 2026-12-27, the first of the two jobs reached the 60
minutes and the second took 37 (run
[52143310207](https://github.com/matsumotory/ngx_mruby/actions/runs/52143310207)),
and in the nightly run of 2026-12-26, two of the 20 jobs under valgrind reached
them (run
[51989598969](https://github.com/matsumotory/ngx_mruby/actions/runs/51989598969)).
So the cell runs as three jobs. What a job does before the tests (it builds
OpenSSL, mruby and nginx) took 3 to 10 minutes in the last two of these runs,
and the build of `ngx_otel_module` 7 to 8 more in each job of the cell that has
it ([OpenTelemetry](#opentelemetry)).

`event_change.rb` and `mcp_checks.rb`, the two longest cases, send fewer requests
under valgrind since then ([Testing](#testing)): in an ubuntu:22.04 container on
linux/arm64, `event_change.rb` took 582 seconds instead of 1133, and
`mcp_checks.rb` 434 instead of 534. By the weights of `test/t/cases/_part.rb`,
the tests of each job take 29 minutes. The runners differ in speed by a factor of
two: over the ten jobs of part 2/2 of the nightly run
[51829159893](https://github.com/matsumotory/ngx_mruby/actions/runs/51829159893)
of 2026-12-25, `event_change.rb` took 677 to 1422 seconds.

A cell under valgrind runs `test.sh` with `NGINX_HEATTIME=180` ([Waiting for
nginx to listen](#waiting-for-nginx-to-listen)) and nginx with these options:

```sh
valgrind --error-exitcode=99 --keep-debuginfo=yes --leak-check=full --show-leak-kinds=definite,indirect,possible --errors-for-leak-kinds=definite,indirect --suppressions=test/valgrind.supp --log-file=$RUNNER_TEMP/valgrind/valgrind.%p.log
```

`--keep-debuginfo=yes` keeps the names of the functions of the dynamic
module, which nginx unloads before valgrind writes its report. Without it, the
frames of ngx_mruby, mruby and the gems in the report of a leak are `???`, and
an entry of `test/valgrind.supp` cannot name them.

When `test/ci/changes.sh` gives `build` `standard` or `full` (a change
of the code or of the tests, as for the four standard cells), the author
runs the suite under valgrind with these options before marking the pull
request ready; the cell under valgrind repeats it on the x86-64 runner. Run it in a checkout
of its own (for example `git archive HEAD | tar -x -C DIR`), because a
sanitizer build in the same checkout leaves mruby built with other flags.
valgrind needs Linux; on macOS, run it in a Linux container, from the top
of that checkout:

```console
$ docker run --rm --init -v "$PWD":/work -w /work ubuntu:22.04 sh -c 'apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y build-essential rake ruby bison git gperf wget ca-certificates curl zlib1g-dev libpcre3-dev libssl-dev python3-pip valgrind >/dev/null && mkdir -p build/valgrind && NGINX_HEATTIME=180 NGINX_RUNNER="valgrind --error-exitcode=99 --keep-debuginfo=yes --leak-check=full --show-leak-kinds=definite,indirect,possible --errors-for-leak-kinds=definite,indirect --suppressions=$PWD/test/valgrind.supp --log-file=$PWD/build/valgrind/valgrind.%p.log" sh test.sh && grep -h "ERROR SUMMARY" build/valgrind/valgrind.*.log | sed "s/^==[0-9]*== //" | sort | uniq -c'
```

On Linux, run the part inside the quotes after the installation of the
packages. The last command prints each distinct `ERROR SUMMARY` line with
the number of logs that have it; every line has to count 0 errors, and
at least one log has to have the line, as the step "Check the valgrind
reports" below requires. `--init` makes a process of the container reap
the processes that the tests leave when they exit.

This form, and the form of the sanitizer section, build against the
OpenSSL of Ubuntu 22.04 (its `libssl-dev`, OpenSSL 3.0.2), while every
cell of CI removes `libssl-dev` and builds against OpenSSL 3.5.10 built
from source, one cell of the full matrix against 4.1.1 ([Which jobs a run starts](#which-jobs-a-run-starts)). The
cells cover that difference.

valgrind counts an error for each memory error that occurs (an invalid
read or write, a conditional jump or a system call on an uninitialised
value, an invalid or mismatched free) and for each loss record of the
kinds `definite` and `indirect` that `test/valgrind.supp` does not
suppress, and prints the count, with the number of distinct stacks
(contexts), in its `ERROR SUMMARY` line when nginx exits: an invalid read
in a handler that 20 requests ran gives `20 errors from 1 contexts`. With
`--error-exitcode=99`, valgrind also exits with 99 when the count is not 0.
`test.sh` prints the exit status of nginx when it has stopped it
(`test.sh: nginx (pid 374) exit status 99` after valgrind counted errors;
see [Stopping nginx](#stopping-nginx)), but does not take it into its own,
so the step "Check the valgrind reports" reads the logs instead: it prints each log, and fails unless at least one
log has an `ERROR SUMMARY` and every `ERROR SUMMARY` counts 0 errors. A
cell without any `ERROR SUMMARY` fails as well: valgrind did not finish its
report.

Possibly lost blocks are printed with their stacks, but are not errors. At
the exit of the test nginx (`master_process off`), nginx has destroyed the
pool of the cycle, and the arrays of connections and events that
`ngx_event_process_init()` allocated, the table of `ngx_crc32_table_init()`
and the pools of the connections that are still open are left. valgrind
finds only interior pointers to them and reports them as possibly lost.
Their number depends on the connections that are open when nginx exits: in
the CI runs
[40819115837](https://github.com/matsumotory/ngx_mruby/actions/runs/40819115837),
[40820233191](https://github.com/matsumotory/ngx_mruby/actions/runs/40820233191)
and
[40821209339](https://github.com/matsumotory/ngx_mruby/actions/runs/40821209339)
of 2026-10-29, each of the 16 cells under valgrind reported from 5 blocks
(85,440 bytes) to 8 blocks (86,208 bytes), and the cell of nginx 1.31.6
with the static module gave 5, 7 and 7 blocks in these three runs. A leak
of ngx_mruby, mruby or a gem that drops the last pointer to a block is
definitely lost, and fails the cell. A request or connection that ngx_mruby
never finalizes keeps its pools until nginx exits, and valgrind reports
them as possibly lost, so it does not fail the cell. In the run
40824899601, the pool of an upstream connection that was still open at exit
is possibly lost, with `ngx_mrb_post_fiber` in the stack of its allocation.
The `soak` job, which compares the connections, timers and file descriptors
of the worker between samples ([Soak test for
memory](#soak-test-for-memory)), is the check for such leaks.

`test/valgrind.supp` suppresses only allocations of nginx itself and one
report on a correct call of mruby, each with its stack and the reason in a
comment: today the environment that
`ngx_set_environment()` allocates, which nginx leaves allocated at exit on
purpose (`ngx_cleanup_environment()` and
`ngx_cleanup_environment_variable()` in `nginx.c`), and the connection and
event arrays that
`ngx_event_process_init()` allocates in a worker process (the nginx of
`test/t/cases/_workers.rb`, "Several workers and reloads" above) or in a single
one. The
environment is an array, definitely lost in every cell (8 bytes, or 16
bytes with the 1.30 line: seen on nginx 1.30.6, and `src/core/nginx.c`
and `src/event/quic/ngx_event_quic_bpf.c` did not change up to 1.30.8),
and a copy of each entry of the form
`NAME=value` (an `env NAME=value;` of the configuration, or a variable
that nginx sets itself), which only the array points to. nginx 1.30.6,
built with `--with-http_v3_module` as `test.sh` builds it, sets one such
variable, `NGINX_BPF_MAPS`, also when `quic_bpf` is off, and valgrind
reports its copy as indirectly lost (16 bytes) in each worker of
`test/t/cases/_workers.rb` (the nightly runs
[45876222175](https://github.com/matsumotory/ngx_mruby/actions/runs/45876222175)
and
[46049657554](https://github.com/matsumotory/ngx_mruby/actions/runs/46049657554));
nginx 1.31.8 does not set it while `quic_bpf` is off. nginx never frees
the connection and event arrays; a worker that ends on SIGTERM destroys the cycle
pool that points at them and exits, and on the x86-64 runner valgrind
reports them as definitely and indirectly lost (14,848 and 2 x 6,144
bytes in each such worker, in the first CI run of #706), where the arm64
container reports them as possibly lost. That entry needs the frame
`ngx_worker_process_init`. The next one is for the same arrays of a single
process: the nginx of `test/t/cases/hash_many_names.rb`, which also runs under
valgrind, leaves no pointer to them on the x86-64 runner either (15,360 and
2 x 6,144 bytes, in the first CI run of #1148). The last entry is not a leak. In the cells that build OpenSSL from
source, valgrind 3.18.1 reports that the ranges of a `memcpy` overlap. The
call is the `memmove` of mruby's `mrb_float_to_str()`, for which gcc emits a
call to `__memmove_chk`, and `memmove` allows overlapping ranges (the nightly
run [46484983771](https://github.com/matsumotory/ngx_mruby/actions/runs/46484983771)).
An entry is added only with the stack of the report and the
reason why the block is not ngx_mruby's, or why the call is correct; a leak
with a frame of ngx_mruby, mruby or a gem is not suppressed.

## Running the tests under AddressSanitizer and UndefinedBehaviorSanitizer

When `test/ci/changes.sh` gives `build` `standard` or `full` (a change
of the code or of the tests, as for the four standard cells), the author
runs the suite with `-fsanitize=address,undefined` before marking the
pull request ready; the sanitizer cell of the CI matrix builds with the
same flags, without `-DNGX_HAVE_NONALIGNED=1` (the x86-64 build of nginx
defines it, below), and repeats it on the x86-64 runner (against OpenSSL 3.5.10,
as [valgrind in CI](#valgrind-in-ci) says after its docker form). Run it in a checkout of its own (for example `git archive
HEAD | tar -x -C DIR`): an existing mruby build is not rebuilt when only
the flags change. On Linux, with gcc or clang:

```console
$ sudo sysctl -w vm.mmap_rnd_bits=28     # ASan and the kernel's high-entropy ASLR do not mix
$ export NGINX_EXTRA_CC_OPT="-fsanitize=address,undefined -fno-omit-frame-pointer -DNGX_DEBUG_PALLOC -DNGX_DEBUG_MALLOC -DNGX_HAVE_NONALIGNED=1"
$ export NGINX_EXTRA_LD_OPT="-fsanitize=address,undefined"
$ export NGX_MRUBY_CFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer"
$ export NGX_MRUBY_LDFLAGS="-fsanitize=address,undefined"
$ export ASAN_OPTIONS="detect_leaks=1"
$ export LSAN_OPTIONS="suppressions=$PWD/test/lsan.supp"
$ export UBSAN_OPTIONS="print_stacktrace=1:suppressions=$PWD/test/ubsan.supp"
$ NGINX_RUNNER=exec sh test.sh
$ grep -HnE 'ERROR: (AddressSanitizer|LeakSanitizer)|runtime error:|SUMMARY: (AddressSanitizer|UndefinedBehaviorSanitizer)' $(find build/nginx/logs $(ls -d build/nginx/second_instance 2>/dev/null) -type f -name '*.log')
```

On macOS, run it in a Linux container, from the top of that checkout.
The `sysctl` line is for the kernel that the container shares, which a
container cannot change. Read its value first:

```console
$ docker run --rm ubuntu:22.04 cat /proc/sys/vm/mmap_rnd_bits
```

At 28 or below, nothing is needed. Above 28, set it to 28 where that
kernel runs (the Linux VM of the container runtime), as the sanitizer
cell of CI does with `sudo sysctl -w vm.mmap_rnd_bits=28` before it
builds: ASan's shadow memory layout fails with a higher entropy.

```console
$ docker run --rm --init -v "$PWD":/work -w /work ubuntu:22.04 sh -c 'apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y build-essential rake ruby bison git gperf wget ca-certificates curl zlib1g-dev libpcre3-dev libssl-dev python3-pip >/dev/null && export NGINX_EXTRA_CC_OPT="-fsanitize=address,undefined -fno-omit-frame-pointer -DNGX_DEBUG_PALLOC -DNGX_DEBUG_MALLOC -DNGX_HAVE_NONALIGNED=1" NGINX_EXTRA_LD_OPT="-fsanitize=address,undefined" NGX_MRUBY_CFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" NGX_MRUBY_LDFLAGS="-fsanitize=address,undefined" ASAN_OPTIONS=detect_leaks=1 LSAN_OPTIONS=suppressions=$PWD/test/lsan.supp UBSAN_OPTIONS=print_stacktrace=1:suppressions=$PWD/test/ubsan.supp && NGINX_RUNNER=exec sh test.sh && ! grep -HnE "ERROR: (AddressSanitizer|LeakSanitizer)|runtime error:|SUMMARY: (AddressSanitizer|UndefinedBehaviorSanitizer)" $(find build/nginx/logs $(ls -d build/nginx/second_instance 2>/dev/null) -type f -name "*.log")'
```

The command exits 0 when `test.sh` passed and the `grep` found no
report. The container uses gcc 11 of Ubuntu 22.04, the compiler of the
sanitizer cell.

The last line of the Linux commands reads the files that the "Check for sanitizer reports" step
of the CI cell reads, with the same pattern; the step fails when a line
matches. A report goes to the stderr of the process that wrote it, and that
is one of these files:

| File | Whose stderr |
|---|---|
| `build/nginx/logs/error.log` | the test nginx, once it has opened its log (its leak report at exit included) |
| `build/nginx/logs/stderr.log` | the test client (`test/t/ngx_mruby.rb` and the case files; `test.sh` redirects it), and so the processes that the tests start without redirecting it: `nginx -t`, the `nginx -s quit` of the stream-only test, an nginx before it has opened its log |
| the other `build/nginx/logs/*.log` | the nginx processes that the tests start with a log of their own, after they have opened it (`stream_only.error.log` of the stream-only test, which runs nginx with `daemon on`; `workers_MODE.error.log` and `workers_MODE.stderr.log` of the master and the workers of `test/t/cases/_workers.rb`, the second from its start) |
| `build/nginx/second_instance/<mode>/*.log` | the second nginx of `test/t/cases/_second_instance.rb` (`error.log`, `stderr.log`, `stdout.log`) |

`build/nginx/second_instance/` is missing when `test.sh` stopped before the
case files; the step then reads the other files and says so. The step does
not read the `*.log.bak` files, in which `test.sh` keeps the
logs of an earlier run in the same directory. A report of the test nginx
from before it opened `error.log` goes to the terminal (in CI, the output of
the `script` step), as the next paragraph says.

`NGINX_EXTRA_CC_OPT` and `NGINX_EXTRA_LD_OPT` are appended to nginx's
`--with-cc-opt` and `--with-ld-opt`; `NGX_MRUBY_CFLAGS` and `NGX_MRUBY_LDFLAGS`
reach the mruby build. Do not combine the sanitizers with valgrind. nginx
sends its stderr to `error.log` once the configuration is loaded, so reports
from code that runs while nginx parses the configuration (directive handlers,
script compilation, `mruby_init_code`) appear on the terminal instead; read
both. `test/ubsan.supp` lists the reports that come from nginx itself and
from Onigmo, the engine of `Regexp` in mruby-onig-regexp, each with the
reason. Among them are the `alignment` reports of nginx's parser of the
request line (`src/http/ngx_http_parse.c`), HTTP/2 module and QUIC code
(`src/http/v2/`, `src/event/quic/`): on x86, where the configuration of nginx
defines `NGX_HAVE_NONALIGNED`, they read four characters of a method, and
read and write the 16- and 32-bit numbers of frames and packets, with one
load or store at any offset, and the HTTP/2 and HTTP/3 requests of
`test/t/cases/http2_http3.rb` run the code of the last two. On arm64 nginx
takes them byte by byte, unless `NGX_HAVE_NONALIGNED` is defined. The commands
above define it, so a run on arm64 shows these reports as the x86-64 cell of
CI does. Onigmo reads the operands of a compiled pattern in the same way on
x86 only (`regexec.c`), and `test/t/cases/regexp_match_variables.rb` matches
regular expressions in nginx; a run with `--platform linux/amd64` shows those
reports.

The list applies through `UBSAN_OPTIONS`, and in the worker processes through
`test/ubsan_options.c`. The runtime of UBSan reads `UBSAN_OPTIONS` at the
first report of a process, from the memory that holds the environment which
the process started with, and nginx writes the title of a worker over that
memory. When `NGINX_EXTRA_LD_OPT` has `-fsanitize=` with `undefined`,
`test.sh` therefore compiles that file and links it into nginx: its function
`__ubsan_default_options()` returns `print_stacktrace=1` and the path of
`test/ubsan.supp`, and the runtime takes them in every process before it reads
`UBSAN_OPTIONS`. A test that starts nginx with a master process needs nothing
of its own for this.

`test/lsan.supp` is the list for LeakSanitizer, which reads its options when
the process starts: nginx
never frees `cycle->connections` and the two event arrays it allocates in
`ngx_event_process_init`, and whether LeakSanitizer reports them at exit
depends on whether anything outside them still points at them, so without
the suppression a run can fail on nginx's own allocations. With the gcc 11
runtime that CI uses, a suppressed block hides nothing else; the LLVM
runtime and gcc 12 and later also treat a suppressed block as a root, so
there a block reachable only from those arrays is not reported either.

`NGX_DEBUG_PALLOC` and `NGX_DEBUG_MALLOC` are macros of nginx. Without
`NGX_DEBUG_PALLOC`, a pool of nginx gets a block with one `malloc` and puts
small allocations next to each other in it. An access that runs from one of
them into the next stays in the block, so ASan does not report it. With the
macro, `ngx_palloc()` and `ngx_pnalloc()` call `malloc` for each allocation,
so ASan reports an access that runs past its end. `ngx_pfree()` then frees
small allocations as well, so ASan also reports an access after that.
`ngx_pnalloc()`, which is for bytes at any address, then returns the aligned
memory of `malloc`, so UBSan does not report a misaligned access of code
that uses such memory as a struct or as integers; no other cell runs UBSan.
With `NGX_DEBUG_MALLOC`, the slab allocator fills the memory of a shared
zone with 0xA5 when it sets the zone up, and each chunk when it is freed.
ASan does not watch what is allocated or freed inside a shared zone; a read
of a freed chunk returns the 0xA5 bytes, which a test that looks at the
value can see. Both macros go to nginx only, which also compiles ngx_mruby.
No other cell sets them, so the cell under valgrind runs the pools as a
build without the macros does.

## Testing the OpenSSL options of configure

`test/configure_openssl_src_test.sh` runs `./configure` with
`--with-openssl-src`, `--with-openssl-rpath` and `--with-openssl-opt` in a
directory of its own, on source trees that hold only the version of OpenSSL. It
checks the directory that a dynamic build gives to nginx for shared libraries,
the values for which `configure` stops, the options for the build of OpenSSL, and
what `make` builds again when they change. It builds nothing, and takes about a
minute:

```console
$ sh test/configure_openssl_src_test.sh
```

No CI job runs it. The author of a change of `configure.in` or `Makefile.in` runs
it before the pull request is marked ready.

## nginx's own test suite (nginx-tests)

`sh test/nginx-tests/run.sh` runs nginx's own test suite,
[nginx-tests](https://github.com/nginx/nginx-tests), three times with
`prove`, on the nginx version in `nginx_version`, and compares the results:

| Run | nginx | Compared with | A difference shows |
|---|---|---|---|
| `plain` | without ngx_mruby | | what fails in nginx itself, in the suite or on the machine |
| `mruby` | with ngx_mruby, and nothing configured for it | `plain` | that the module changes nginx although no directive asks for it |
| `code` | the same binary as `mruby`, with ngx_mruby handlers and filters in every configuration of the suite | `mruby` | that a handler or filter changes a response that its code does not change |

Both binaries are built from the same source with the same options:

- `run.sh` first runs `test.sh` with `TEST_SH_SKIP_TESTS=1`, which builds
  mruby (with `-DMRB_GC_STRESS`), its gems and the nginx of `test.sh` (see [Testing](#testing)) in
  `build/`, and stops after the install: it writes no test configuration,
  kills no nginx and starts none. `run.sh` unsets `BUILD_DYNAMIC_MODULE`,
  which would build into `build_dynamic/` instead.
- It then builds the two nginx of the runs in `build_nginxtests/plain/src`
  and `build_nginxtests/mruby/src`: the static module (for `mruby`), the
  options that `test.sh` gave nginx (`NGX_CONFIG_OPT` of the generated
  `Makefile`), and the modules that
  test files of the suite need, of which `test.sh` builds only some
  (`NGINX_MODULES` in `run.sh`: mail, the SSL, preread, realip and GeoIP
  modules of stream, and the optional HTTP modules, such as realip, sub,
  slice, gunzip, dav, mp4, XSLT, the image filter and perl). A test file
  whose module is missing is skipped, so without them the skipped files say
  nothing. The `configure arguments` lines of `nginx -V` in the summary show
  the options of both. What `nginx -V` prints, the compiler and OpenSSL
  included, may differ only by the two modules of ngx_mruby: else the results
  are not compared (status 2), as when `plain/` of an output directory that is
  used again was built with another compiler. Remove `plain/` then.

The test files write their own nginx configurations, and none has an mruby
directive. In the run `mruby`, each start and reload of nginx creates an
`mrb_state` of ngx_mruby for each `http {}` and each `stream {}` block while
nginx reads the configuration (`mrb_open`, under `MRB_GC_STRESS`), and
`mrb_open` runs the Ruby code of mruby's core and of the bundled gems. Each
stream session passes ngx_mruby's handler of the access phase, which has no
code to run. The phase handlers and the filters of HTTP are added to nginx
only when a directive asks for them (in `src/http/ngx_http_mruby_module.c`,
`ngx_http_mruby_handler_init` adds the phase handlers and
`ngx_http_mruby_init` the filters), so no request passes them in this run:
that is what the run `code` is for.

### The code of the third run

`run.sh` puts `test/nginx-tests/code/http.conf` into every `http {}` block of
the suite and `stream.conf` into every `stream {}` block, through the
variables `TEST_NGINX_GLOBALS_HTTP` and `TEST_NGINX_GLOBALS_STREAM` of
nginx-tests. The directives of the `http {}` block hold for every server and
location of the test file. The code runs for every request and session and
reads what scripts commonly read, but changes nothing, so every difference
from the run without code needs an explanation:

| Directive | The code reads | Result |
|---|---|---|
| `mruby_init_worker_code`, `mruby_exit_worker_code`, and those of stream | the name of the module; the exit code writes how often each block ran | |
| `mruby_post_read_handler_code` | the request line, a header | `Nginx::DECLINED` |
| `mruby_server_rewrite_handler_code` | the URI, the arguments, all request headers | none |
| `mruby_rewrite_handler_code` | the URI, the file name, the document root, a variable | none |
| `mruby_access_handler_code` | the URI, `Authorization`, `$remote_addr` | `Nginx::DECLINED` |
| `mruby_content_handler_code` | the URI, the content type | `Nginx::DECLINED` |
| `mruby_output_header_filter_code` | the URI, all response headers, `$status` | |
| `mruby_output_event_filter_code` | an event; the suite has no event stream, so the filter only looks at each response | |
| `mruby_output_body_reader_code` | the whole body, its size and its content encoding | |
| `mruby_log_handler_code` | the URI, `$status`, `$request_time`, `$body_bytes_sent` | |
| `mruby_stream_code` | the client address, the status of the session | none |

Three handlers return `Nginx::DECLINED` because their result decides about
the request: without a result, a content handler answers with an empty body,
and a post-read or access handler goes on as with `Nginx::OK`, which ends
the phase of the one and allows the request under `satisfy any` for the
other ([Nginx.return](../class_and_method/README.md#nginxreturnnginx_status_code)).
A rewrite or server rewrite handler goes on without a result.

Not in the code, each for its reason:

- the body filter (`mruby_output_body_filter`), which holds the response
  header back until it has the whole body, by design. Many files of the
  suite are on responses that arrive in parts, so many would differ, and the
  comparison could not tell a defect from the design;
- code that waits (`Nginx::Async`), which adds time to requests whose time
  the suite measures. A stream handler that waits also discards the
  datagrams that arrive meanwhile, by design;
- `mruby_set`, which gives a value to a variable that the configuration
  names, and the handlers of the SSL handshake, which choose the certificate
  of a `server {}`: neither holds for the servers of a test file from the
  `http {}` block.

A file that fails with the code and not without it is a finding, unless
`test/nginx-tests/code/known.txt` lists it with exactly the failed subtests
and the reason: "by design" with the place in `docs/` that describes it, or
"defect" with the row of the queue in [HANDOFF.md](../HANDOFF.md) that
carries it. When other subtests of a listed file fail, or it passes, that is
a finding too, so the list cannot hide more than it names and does not
outlive its reasons: the fix of a listed defect removes its lines.
`summary.md` shows the listed files with their reasons.

### The pinned commit of nginx-tests

nginx-tests has no releases or tags. `run.sh` fetches the commit in
`NGINX_TESTS_COMMIT`, `ec44bc80c4bf` (the head of `master` on 2026-10-19,
committed on 2026-10-16), so that a test added upstream does not change the
results without a change in this repository. A pull request of its own moves
the pin, and quotes the summaries before and after; a change of
`nginx_version` is a reason to move it, because new test files of
nginx-tests test the features of new nginx versions and skip themselves on
older ones.

### Running nginx-tests

The author of a pull request runs `run.sh` before marking it ready when
the change touches an input of the nginx binary (`sh test/ci/changes.sh
BASE HEAD` gives `code` `true`), `test.sh` or `test/nginx-tests/`, and
quotes the counts of `summary.md` and the exit status under "How was this
tested" ("Build and test" in [AGENTS.md](../../AGENTS.md)). A finding, such
as a test file that fails with ngx_mruby only or with the code only, fails
the run, and the author fixes the change; pull requests do not run
nginx-tests in CI.

`run.sh` needs Linux, a user other than root (the test files write their
configurations to directories that only that user can read, and nginx
started by root runs its workers as `nobody`), and what `test.sh` needs.
The packages are in `test/nginx-tests/packages.txt`, for Ubuntu 22.04: those
of the builds, and the perl modules and programs of the test files. A test
file whose perl module or program is missing is skipped, not failed. The
build stops when a library of `NGINX_MODULES` is missing, except for one of
the two GeoIP libraries, because nginx needs only one: without libmaxminddb,
for example, `geoip2.t` and `stream_geoip2.t` are skipped. A skipped file
checks nothing, so a skip that `test/nginx-tests/skips.txt` does not list is
a finding (see below), and a missing package shows.

```console
$ sudo apt-get install --no-install-recommends $(cat test/nginx-tests/packages.txt)
$ sh test/nginx-tests/self-test.sh
$ sh test/nginx-tests/run.sh
```

On macOS, run it in a Linux container of the image `ubuntu:22.04`, on a
copy of the tree mounted at the same path. The command installs the
packages and runs `run.sh` as a user other than root:

```sh
D=$HOME/ngx_mruby-nginx-tests   # any directory outside the checkout
rm -rf "$D" && mkdir -p "$D" && git archive HEAD | tar -x -C "$D"
docker run --rm -v "$D:$D" -w "$D" ubuntu:22.04 sh -c 'apt-get -qq update && DEBIAN_FRONTEND=noninteractive xargs -a test/nginx-tests/packages.txt apt-get -qq install -y --no-install-recommends >/dev/null && useradd -m nt && chown -R nt "$PWD" && su nt -c "NGX_MRUBY_COMMIT='"$(git rev-parse HEAD)"' sh test/nginx-tests/run.sh"'
```

A first run builds mruby, and nginx three times: `run.sh` took 6 minutes 56
seconds to 7 minutes 35 seconds on CI's runner. A later run in the same copy
reuses mruby and the build without ngx_mruby (while its nginx version and
options stay the same, `build_nginxtests/plain/build_stamp`); nginx with
ngx_mruby is built each time. In one checkout, `run.sh` and `test.sh` build
into the same `build/`, so do not run them there at the same time.

The test files start nginx on ports from 8000 to 8999 that they lock, so
they run in parallel: three times as many as the CPUs that `run.sh` may use,
those of its container when that has a limit, and at most 12, because they
wait more than they compute. `NGINX_TESTS_JOBS` sets another number.
`http_listen.t` runs before the others (`test/nginx-tests/rules.yml`): it
needs the ports 8182 and 8183, which a file beside it can hold, and skips
itself when it does not get them. The test files do not use the ports of
`test.sh`, and `test.sh` stops only the nginx that it started ("Stopping
nginx" above).

The three runs follow each other: two or three of them at the same time took
less time, but then test files that measure time failed now and then. Work
of other programs on the machine has the same effect, and it can fail any
file, because the suite gives nginx five seconds to start. So `run.sh` runs
the files that differ between two runs once more, one at a time, in both
runs. A file that differs again is a finding, and so is one that the repeat
skips in the run that is compared, because it did not run again. A file that
does not differ is no finding, but it stays visible, because a defect can show only now and then
as well: `summary.md` lists it with the results of both times, and in CI it
is a warning. When more than 10 files differ in a comparison, none of them
is repeated, and each is a finding.

Environment variables: `NGINX_TESTS_OUT` (the output directory, by default
`build_nginxtests`), `NGINX_TESTS_SRC` (a checkout of nginx-tests at the
pinned commit, without changes, used instead of the fetch, for example when
github.com is unreachable), `NGINX_TESTS_JOBS`, `NGINX_TESTS_FILES` (test files to run
instead of all, for example `NGINX_TESTS_FILES='access.t proxy.t'`) and
`NGX_MRUBY_COMMIT` (the ngx_mruby commit that the summary names; by
default `GITHUB_SHA` in GitHub Actions, else `HEAD` of the checkout). Extra
arguments of `run.sh` go to `test.sh`, and so to `./configure`. The
variables of nginx-tests itself work as well: to read the error log of a
failed file, run it again alone with `TEST_NGINX_LEAVE=1` (keeps its
temporary directory) or `TEST_NGINX_CATLOG=1` (prints the log).

The output, in `build_nginxtests/`:

| File | Content |
|---|---|
| `summary.md` | The counts of the three runs, the findings, the files that differed once, the files of `known.txt` that failed as listed, the other failed files, the messages of nginx that one run printed more often than another, how often each block of the code ran, the reasons of the skips, the configure arguments of both builds |
| `only-mruby.txt`, `both.txt`, `only-plain.txt` | The test files that failed with ngx_mruby only, with and without it, and without it only |
| `only-code.txt`, `known-code.txt` | The test files that failed with the code only: those that are findings, and those that `known.txt` lists |
| `once-mruby.txt`, `once-code.txt` | The test files that differed with ngx_mruby or with the code, and not when they were repeated |
| `plain/`, `mruby/`, `code/` | For each run: `prove.log` (the output of `prove`), `tap/` (what each test file gave to `prove`), `results.tsv` (a line for each test file: the file, `passed`, `failed` or `skipped`, and the reason of a skip or the failed subtests), `nginx-V.txt`; in `code/`, also `ran.tsv`, the counts that each worker wrote when it ended |
| `repeat/` | The names of the files that were repeated (`mruby.txt`, `code.txt`), and the same output for the two runs of each comparison, for example `mruby/mruby/` and `mruby/plain/` |

When `summary.md` and the lists are there from an earlier run, `run.sh` first
writes `No results` into them, so that the results of that run are not taken
for those of a run that stops.

`test/nginx-tests/results.pl` reads `prove.log`: a file fails when its
entry in prove's "Test Summary Report" has failed subtests, a wait status
other than 0 or parse errors (a missing or wrong plan), and a file whose
entry has only TODO subtests that passed has passed. It stops when the log
is not a complete run of prove. `test/nginx-tests/compare.pl` compares the
runs and writes the lists and the summary. These are findings:

- a test file that differs from the run it is compared with, and differs
  again when it is repeated:
  - it fails, and does not fail in the other run;
  - it fails in both, and a subtest fails or the file ends in a way (a wrong
    plan, a signal, another exit status) that the other run does not have;
  - it is skipped, and is not skipped in the other run: nginx did not start,
    or the file did not get what it needs of the machine, such as the ports
    of `http_listen.t`;
  - `known.txt` lists it, and it does not fail as listed;
- a process of nginx that a signal ended, more often than in the run it is
  compared with, also when the test file passes because it expects alerts,
  and also when the repeat does not show it. They are counted for each log:
  `tap/` of each test file, which has the alerts of a file that expects them,
  and `prove.log`, which has those of the others together;
- a test file that is skipped with and without ngx_mruby, and that
  `skips.txt` does not list with the reason that it prints;
- an exception that a block of the code raised;
- in a run of the whole suite, a block of the code that never ran, and a file
  of `known.txt` that the suite does not have.

Two things do not change the exit status:

- the master process of nginx ends with a signal or an error when it exits,
  for example while ngx_mruby closes its `mrb_state`: nginx-tests does not
  look at the exit status of nginx. The suite of ngx_mruby does, in the cases
  that start an nginx of their own (`master exited 0` in
  `test/t/cases/workers.rb`, for example), and its runs under
  AddressSanitizer and under valgrind report a wrong access to memory there;
- nginx prints a message with ngx_mruby that it does not print without it.
  `summary.md` lists such messages. The error logs of the test files are not
  compared, except for the signals above.

`sh test/nginx-tests/self-test.sh` checks the scripts without nginx. For
`results.pl` and `compare.pl`, it uses the output of `prove` for the small
test files in `test/nginx-tests/self-test/`, which pass, fail, skip or break
their plan on purpose, differently for the three runs (the table at the top
of `self-test.sh`). It runs `run.sh` on a stub suite, for the order of the
test files, the repeats and the exit statuses.

`run.sh` exits with:

| Status | Meaning |
|---|---|
| 0 | The three runs were made and compared, and there is no finding. A file that fails in every run, that fails as `known.txt` lists it, or that differed only once does not change it |
| 1 | There is a finding. All the output above is written, and the findings are printed |
| 2 | `compare.pl` could not compare: a missing or empty result file, runs of different files, two nginx that do not differ by ngx_mruby alone, a line of `known.txt` or `skips.txt` that is not in its form, or code that never ran in a run of the whole suite |
| 3 | `run.sh` stopped before the comparison: run from another directory or as root, the suite at another commit or with changes, a failed fetch or build, or a log that is not a complete run of `prove` |

The self-test checks the four statuses, 2 and 3 with each of these causes,
except for a failed fetch, and for an incomplete log, on which it runs
`results.pl` alone.

### nginx-tests in CI

Pull requests do not run nginx-tests: their authors run it locally, as
[Running nginx-tests](#running-nginx-tests) says. CI keeps a nightly run
of the tip of `next`. `.github/workflows/nginx-tests.yml` runs the
self-test and `run.sh` on `ubuntu-22.04` on "Run workflow" only (`gh
workflow run nginx-tests.yml --ref next`): GitHub runs a schedule only
from the workflow files on the default branch, `master`, which has no
copy of this workflow, so `.github/workflows/nginx-tests-nightly.yml` on
`master` starts it on `next` every day at 19:23 UTC (04:23 JST), waits
for the run, and fails when that run fails, as `valgrind-nightly.yml` on
`master` dispatches the nightly runs of `test.yml` ([valgrind in
CI](#valgrind-in-ci)). When `nginx-tests-nightly` fails, its job summary
links the run of `nginx-tests.yml`, which has the results. The job summary
of `nginx-tests.yml` is `summary.md`, each finding is an error annotation
and each file that differed only once a warning, and the artifact
`nginx-tests` has the output above without the copies of the nginx source.

The job fails when there is a finding, and when the self-test, a build, the
fetch or `prove` itself fails, or `summary.md` is missing; a file that fails
in every run does not fail it. `ci-ok` does not need it (see [Required status
check](#required-status-check)), and the CI run of a ready pull request does
not include it.

On the runner, the job took 7 minutes 38 seconds, 7 minutes 56 seconds and
9 minutes 19 seconds from its start to its end in three runs of 2026-12-23:
2 minutes 21 seconds to 2 minutes 45 seconds for the builds, 90 to 101
seconds for each of the three runs of the suite, and 23 to 28 seconds for the
packages, but 1 minute 33 seconds in the longest job. The nightly run of
2026-12-22 made two runs of the suite, without the modules of `NGINX_MODULES`,
and took 9 minutes 4 seconds: 4 test files ran at a time instead of 12, and a
run took 179 seconds.

### Results of nginx-tests

Measured with nginx-tests at `ec44bc80c4bf`, nginx 1.31.11, gcc 11.4.0,
OpenSSL 3.0.2 and perl 5.34, on `ubuntu-22.04` (x86_64) in CI. Before: only
the modules of `test.sh`, and no run with code. After: the three runs above.

| | Run | Test files | Passed | Failed | Skipped | Subtests run |
|---|---|---|---|---|---|---|
| Before ([run 51148933764](https://github.com/matsumotory/ngx_mruby/actions/runs/51148933764), 2026-12-22) | with and without ngx_mruby, the same | 511 | 353 | 1 | 157 | 5297 |
| After ([run 51356631459](https://github.com/matsumotory/ngx_mruby/actions/runs/51356631459), 2026-12-23) | `plain` and `mruby`, the same | 511 | 493 | 3 | 15 | 7513 |
| | `code` | 511 | 487 | 9 | 15 | 7513 |

- No test file fails with ngx_mruby only.
- Three files fail in every run, so in nginx without ngx_mruby too:
  `control_api.t` (subtest 79), `http_resolver.t` (11; the one failure
  "before") and `stream_ssl_preread_protocol.t` (5). The other two were
  skipped before. The pinned commit is older than nginx 1.31.11: at
  nginx-tests `a4a6bbd1163e` (2026-12-22), the three pass on nginx without ngx_mruby;
  moving the pin is a row of the queue in [HANDOFF.md](../HANDOFF.md).
- Six files failed with the code only. `known.txt` lists two of them, with
  these subtests; the other four pass since v3.0.0-rc.5:

  | Files | Subtests | Cause |
  |---|---|---|
  | `error_log.t`, `syslog.t` | 4, 5, 7; 48 | By design: ngx_mruby logs messages at the `info` level around the code of a handler ([Messages logged around the code of a handler](../directives/README.md#messages-logged-around-the-code-of-a-handler)), and these subtests expect a fixed number of messages at that level |
  | `range.t`, `range_clearing.t`, `perl.t`, `image_filter.t` | 31 to 35; 3; 16; 39 | In this run, a status that a header filter of nginx returned after an mruby header filter did not reach the client, which got no response: the 416 of the range filter, and the 415 of the image filter for an image whose `Content-Length` is larger than `image_filter_buffer`. The client gets it since v3.0.0-rc.5 ([release notes](../releases/v3.0.0.md), "A range past the end of a file gets 416 through an output header filter") |

- Each block of the code ran, without an exception: the post-read handler
  10088 times, the access handler 6730, the content handler 2493, the header
  filter 10455, the body reader 8880, the log handler 10314 and the stream
  handler 997.
- One message differs: for `json_set.t`, nginx with ngx_mruby prints the
  warning `could not build optimal variables_hash`, and nginx without it does
  not. ngx_mruby adds the five `$mruby_event_*` variables of
  [mruby_output_event_filter](../directives/README.md#mruby_output_event_filter-and-mruby_output_event_filter_code)
  to every `http {}` block, and this file has so many variables of its own
  that they do not all fit the default size of the hash. nginx builds the
  hash all the same, and the file passes. With two of the five defined in its
  configuration, nginx without ngx_mruby prints the warning too.
- The files that are still skipped are those of `skips.txt`. They need root
  (3 files), the variable `TEST_NGINX_UNSAFE` of nginx-tests (8: files that
  can leave processes or a core dump behind, that take long, that listen on
  the wildcard address, or that do not work with sanitizers), Windows (2), a
  newer `IO::Socket::SSL` (1) and OpenSSL 3.5 (1). `skips.txt` also has
  `ssl_ktls.t`, which is skipped where the kernel has no kTLS, as in a
  container on macOS.

## The suite against mruby master

`sh test/mruby-master/run.sh` builds ngx_mruby with the head of the
`master` branch of [mruby/mruby](https://github.com/mruby/mruby) in place
of the bundled `mruby/`, and runs the suite. It tells early what the next
update of `mruby/` will meet: a change that breaks ngx_mruby, or a fix
that ngx_mruby waits for. It runs by hand only, because its result is needed
when such an update is made, and not every night. It is not a check of a pull request, and nothing
that it finds changes what is bundled.

The script works on a copy of the checkout in `build/mruby-master/tree`
and leaves the checkout as it is:

- It fetches one commit of mruby, without history, with the submodules
  that its tree names (the Prism sources of the compiler), and prints the
  commit.
- It copies the sources, the uncommitted changes included, and puts the
  fetched tree in place of `mruby/`.
- Of the changes of `mruby/` ("Do not" in `AGENTS.md`), the commits of
  mruby/mruby are in its `master` already. Of the changes of this
  repository, it applies the one that handlers which wait need
  (`test/mruby-master/vm-break-vmexec.patch`, `src/vm.c`), as an update of
  `mruby/` would. The summary says whether the patch applied. When it does
  not, the run goes on without it: read `mrb_vm_exec` of that mruby, and
  make the patch again for it, or remove it when it is no longer needed. The
  other changes of this repository are not in the run, so the summary has
  their tests among the failed ones.
- It builds with `test.sh`: the static module, the nginx version of
  `nginx_version`, the options of `test.sh` (`-DMRB_GC_STRESS` included).
  `build_config.rb` is the one of the checkout, so a core gem that this
  mruby no longer has stops the build (see `NGX_MRUBY_CORE_GEMS` there).
  The third-party gems are built at the commits of
  `build_config.rb.lock`, so that the only thing that differs from the
  suite of the checkout is mruby; rake writes the mruby section of the
  lock of the copy, and the script prints the difference.
- It runs the whole suite with `TEST_SH_KEEP_GOING=1
  ONLY_BUILD_NGX_MRUBY=1 sh test.sh` ([Testing](#testing)), keeps the
  output in `build/mruby-master/test.log`, and reads it with
  `test/mruby-master/judge.sh`.

`test/mruby-master/known.txt` lists the tests that fail because mruby
master behaves differently from the bundled mruby, each with the commit of
mruby, what changed, and what the next update of `mruby/` decides: it is
the list of those decisions. The expectations of the tests stay as they
are. A line is the file of tests as `test.sh` names it, `: `, and the line
that the report prints for the test (`test/t/cases/name.rb: Fail: title
[iso]`). The run does not fail for a listed test, so that it fails only for
something new. It fails for a test that is not listed (`summary.md` has
its line, with `Expected` and `Actual`), and when the output cannot
account for what happened: the test nginx ended or did not exit with 0, a
file of tests ended without its report or with another status than that of
a failed test, the files that `test.sh` names as failed at the end are
not as many as those that could be judged, or the suite did not run to its
end. A listed test that did
not fail is named in `summary.md` and does not fail the run: its line is
removed. A line stands for every test of that file with that title, and
for the whole of it, so another assertion of a listed test that begins to
fail is not seen. To read a log again against a
changed list, without a build: `sh test/mruby-master/judge.sh
build/mruby-master/test.log STATUS test/mruby-master/known.txt`, where
`STATUS` is the content of `build/mruby-master/test.status`.

The result is in `build/mruby-master/summary.md` and in the exit status:

| Status | What it means |
|---|---|
| 0 | mruby and ngx_mruby built, and the suite passed, or only listed tests failed (`summary.md` counts them) |
| 1 | a test that is not listed failed, or the run of the suite cannot be accounted for (the logs of nginx are in `build/mruby-master/tree/build/nginx/logs`) |
| 2 | ngx_mruby or nginx did not build against this mruby |
| 3 | mruby did not build |
| 4 | the run stopped before the build: the fetch of mruby or of nginx, or the copy of the checkout |

A failure may also come from a change of the checkout itself. Run
`sh test.sh` on the same commit to tell the two apart. `MRUBY_REF` takes a
branch, a tag or a full commit id, to find the commit of mruby from which
a failure starts. On macOS, run it in a Linux container, from the top of a
checkout:

```console
$ docker run --rm --init -v "$PWD":/work -w /work ubuntu:22.04 sh -c 'apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y build-essential rake ruby bison git gperf wget ca-certificates curl zlib1g-dev libpcre3-dev libssl-dev python3-pip >/dev/null && sh test/mruby-master/run.sh'
```

### The run in CI

`.github/workflows/mruby-master.yml` runs the script on `next`, on
`ubuntu-22.04` with the OpenSSL of the distribution. The run is started by
hand when it is needed, with "Run workflow" (`gh workflow run
mruby-master.yml --ref next`). As for [Proposals](#proposals), the job checks
out `next` whichever branch the run comes from, the file is the same on
both branches, and a change of the job is made in both. The step that runs
the script has a time limit below that of the job, so that a run that hangs
still writes the job summary and saves the logs, and a patch of `src/vm.c`
that did not apply is a warning annotation of the run. It has one cell: a plain run of the static
module, without a sanitizer or valgrind, because what differs from the
runs of `test.yml` is meant to be mruby alone. No pull request runs it and
`ci-ok` does not need it.

When it fails, the summary of the job names the commit of mruby and the
result of the table above, an error annotation repeats both, and the
artifact `mruby-master` has the summary, the output of the suite and the
logs of nginx. The job
runs code of mruby/mruby as it is that day, with a token that can only
read the repository, without credentials in the checkout and without a
cache.

## Mock LLM upstream

`test/soak/mock_llm.rb` (CRuby 3.0 or later) is an HTTP/1.1 server that
answers `POST /v1/messages` the way the Anthropic Messages API does and
`POST /v1/responses` the way the OpenAI Responses API does. It stands for
the upstream of an agent proxy (nginx with ngx_mruby in front of an LLM
API) in these places:

- the soak test (`agent_*` scenarios) and the performance comparison
  (`proxy_*`, `responses_stream_plain_*`, `auth`, `route_json_*`,
  `json_read_*`, `peer_hook_*`, `first_byte_*`), which
  start it as a process of its own on the port base + 2 (12362 and 12372)
  for each scenario, with the options of the scenario (`mock` in
  `test/soak/scenarios.rb`);
- the case `test/t/cases/agent_proxy.rb`, whose helper
  `test/t/cases/_agent_proxy_client.rb` runs it in the helper's process on
  12372 and 12373 while it sends its requests. The case checks recipes of
  an agent proxy that work with the current build, on the server of
  `test/conf/conf.d/60-agent-proxy.conf` (port 18132): a server rewrite
  handler that rejects an unknown client key with 401 and a JSON body from a
  server-level `error_page` (and the request does not reach the upstream);
  an access handler that picks one of two upstream blocks by the `model` of
  the JSON body and replaces the client's credential; `limit_conn` per client
  key, whose rejection becomes a JSON 429 with `retry-after` through
  `limit_conn_status 460` and `error_page`, and whose slot is free again
  after the client closed its stream; an upstream 529 passed to the client
  unchanged; and a log handler that reads `$upstream_status`. The same
  recipes run on `location = /v1/responses` with Responses requests, where
  the proxy's own 401 and 429 bodies use the error format of the Responses
  API and the upstream errors are a 503 and a 429. The case also checks
  that a stream of 50 deltas arrives byte for byte: one Messages stream,
  and one Responses stream for each terminal event;
- the case `test/t/cases/home_gateway.rb`, which runs one on 12372 and one on
  12373 in its own process, as the two model APIs behind the gateway of
  `test/conf/conf.d/165-home-gateway.conf` (port 18247).

```console
$ ruby test/soak/mock_llm.rb --port 12362 --events 50 --hold-after 10
```

| Option | Default | Meaning |
|---|---|---|
| `--port PORT` | (required) | listen on `127.0.0.1:PORT`; repeat it for more ports, which answer the same way |
| `--events N` | 50 | text delta events in a stream: `content_block_delta` (Messages), `response.output_text.delta` (Responses) |
| `--delta-text TEXT` | `hello ` | the text of each text delta event |
| `--hold-after K` | off | write the first K events of a stream, then nothing more until the other side closes the connection |
| `--reset-after K` | off | write the first K events of a stream, then reset the connection (RST) |
| `--status CODE` | off | answer every request with this status and an error body of its API, before any event: on `/v1/messages` an Anthropic error (`overloaded_error` for 529, `api_error` for 503), on `/v1/responses` an OpenAI error (`rate_limit_error` for 429, `service_unavailable_error` for 503, `invalid_request_error` for the other 4xx, `server_error` for the other 5xx) |
| `--delay-ms MS` | 0 | wait MS milliseconds between two events |
| `--silent` | off | read every request and write nothing, until the other side closes the connection |
| `--one-write` | off | write the head and the whole stream with one write |
| `--terminal NAME` | `completed` | the event that ends a Responses stream: `completed`, `incomplete` or `failed` |

A request can override the options for itself with the headers
`x-mock-events`, `x-mock-hold-after`, `x-mock-reset-after`, `x-mock-status`
and `x-mock-delay-ms`, each a number of 0 or more, and `x-mock-terminal`,
one of `completed`, `incomplete` and `failed`. `x-mock-hold-after`,
`x-mock-reset-after` and `x-mock-status` also take `off`, which turns the
hold, the reset or the error status off; `x-mock-events` and
`x-mock-delay-ms` do not. Any other value gets a 400 answer
(`invalid_request_error`) that names the header. nginx forwards the headers
unless the configuration drops them.

Four more headers change the usage and the encoding of an answer, and
without them every answer is the one described below. The usage gets the
tokens of prompt caching with `x-mock-cache-write` (all tokens written to
the cache), `x-mock-cache-write-long` (the part of them written for the
longer lifetime, at most `x-mock-cache-write`) and `x-mock-cache-read`,
each a number of 0 or more. The Messages API then reports
`cache_creation_input_tokens` and `cache_read_input_tokens` beside
`input_tokens`, in `message_start`, in `message_delta` and in an answer
without a stream, and, with `x-mock-cache-write-long`, `cache_creation`
with `ephemeral_5m_input_tokens` and `ephemeral_1h_input_tokens` in
`message_start` and in an answer without a stream. The Responses API counts
them inside `input_tokens`, with `cached_tokens` and `cache_write_tokens`
in `input_tokens_details`, and, with `x-mock-cache-write-long`,
`cache_write_tokens_details` with `ttl_30m_tokens` and `ttl_12h_tokens`.
`x-mock-gzip: on` compresses the answer with gzip when the request's
`Accept-Encoding` names gzip: a stream as one gzip stream that is flushed
after each event, one chunk per event, and an answer without a stream as
one block with its `Content-Length`. Error answers are not compressed. An
answer to a request with `x-mock-gzip` carries `x-mock-content-encoding:
gzip` or `identity`. `x-mock-gzip: always` compresses the answer also for
a request without `Accept-Encoding`. A bad value, or
`x-mock-cache-write-long` above `x-mock-cache-write`, gets the 400 that
names the header.

A Messages request with the field `safeguards` gets an answer with
`safeguard_results`, in `message_delta` or at the top of an answer without a
stream, the places that the
[Claude Code gateway compatibility guide](https://code.claude.com/docs/en/llm-gateway-protocol)
names. The guide does not say what the fields hold: the mock puts the SHA-256
of the request body and the `anthropic-beta` header that it got in the
second, with values that a proxy would write in another way if it read and
wrote them again.

Two headers change an answer without a stream only, each a number of 0 or
more. `x-mock-text-bytes: N` makes its text N bytes long.
`x-mock-hold-bytes: N` writes its head and the first N bytes of its body,
or nothing at all for 0, and then waits until the other side closes the
connection; `held` and `held_closed` count such a request.

`ruby test/soak/mock_llm_test.rb` checks these rules and the answers below
against the mock in its own process (no nginx, about a second);
`test/soak/run.sh` runs it before the soak.

What it answers on `POST /v1/messages`:

- A JSON body with `"stream": true`: 200, `text/event-stream`, chunked. The
  events are `message_start` (with `usage`), `content_block_start`, N
  `content_block_delta` events with the text, `content_block_stop`,
  `message_delta` (with `usage`) and `message_stop`: N + 5 events.
- Any other JSON object: 200 with a message as JSON (`Content-Length`).

On `POST /v1/responses`, with the event types and fields of `openapi.yaml`
in [openai/openai-openapi](https://github.com/openai/openai-openapi) (read
at commit `33248a6`, 2026-10-19):

- A JSON body with `"stream": true`: 200, `text/event-stream`, chunked. Each
  event has an `event:` line with its type and a `data:` line whose JSON
  has the same `type` and a `sequence_number` that counts from 0. The
  events are `response.created` and `response.in_progress` (the `Response`
  object in status `in_progress`, `usage` null),
  `response.output_item.added`, `response.content_part.added` and N
  `response.output_text.delta` events with the text. For the terminal
  event `completed` or `incomplete` follow `response.output_text.done`,
  `response.content_part.done`, `response.output_item.done` and
  `response.completed` or `response.incomplete`, which carries the whole
  `Response` object with the output text and `usage` (`input_tokens`,
  `input_tokens_details`, `output_tokens`, `output_tokens_details`,
  `total_tokens`): N + 8 events. For `failed`, `response.failed` follows
  the deltas, with status `failed`, an `error` and `usage` null: N + 5
  events.
- Any other JSON object: 200 with a `Response` object as JSON (status
  `completed`, `Content-Length`).

On both paths, without `--one-write`, each event is one chunk written with
one write; the response head goes with the first event and the last chunk
with the last event. A body that is not a JSON object gets a 400 with an
`invalid_request_error` in the error format of the API. Another path gets
a 404 (Anthropic format), and `GET /_mock/stats` its counters as JSON
(below).

The answer depends only on the request and the options: the model is the
request's `model`, `input_tokens` is the request body's size in bytes / 4
(rounded up), `output_tokens` is N (6 for an answer without a stream), the
ids and times of a `Response` are fixed, and there are no sleeps but
`--delay-ms`. The drivers and the case compute the expected response with
the same code (`MockLLM.stream_body`, `MockLLM.answer_body`)
and compare it byte for byte. Responses also carry `x-mock-port` (the port
that answered) and, when the request had them, `x-mock-authorization` and
`x-mock-x-api-key` with the values that arrived, so that a test can see
which credential the proxy sent.

The mock never closes an idle keep-alive connection. It closes one only when
the request has `Connection: close` (the answer then has it too), when the
other side closes it, and for `--hold-after`, `--reset-after` and `--silent`. The
counters of `GET /_mock/stats`:

| Counter | Meaning |
|---|---|
| `connections_open` | connections open now, without the one asking |
| `connections` | connections accepted |
| `requests` | `POST /v1/messages` and `POST /v1/responses` requests read |
| `completed` | answers written in full (error statuses included) |
| `held` | requests waiting in `--hold-after`, `x-mock-hold-bytes` or `--silent` now |
| `held_closed` | requests in `--hold-after`, `x-mock-hold-bytes` or `--silent` that the other side closed |
| `reset` | connections reset by `--reset-after` |
| `write_failed` | answers cut short because the other side had closed the connection |

## Published vectors for Nginx::Signature

`test/signature/vectors.rb` gives published test vectors to
[Nginx::Signature](../class_and_method/README.md#nginxsignature-module): the
examples of RFC 7515 (JWS), RFC 7638 (thumbprints), RFC 8037 (Ed25519), RFC
9421 (HTTP Message Signatures), RFC 9530 (`Content-Digest`) and the draft of
Web Bot Auth; eight files of
[Wycheproof](https://github.com/C2SP/wycheproof), a collection of signatures
and keys with known mistakes; and 20 files of the
[suite of the HTTP working group](https://github.com/httpwg/structured-field-tests)
for Structured Fields. It runs the gem in the `mruby` command that the
build of ngx_mruby writes, without nginx:

```console
$ sh test.sh                          # or any build of this checkout
$ ruby test/signature/vectors.rb      # CRuby 3.0 or later
```

The script downloads the 34 files, each at a fixed version, compares their
SHA-256 with those in the script, and prints the number of the accepted and
the refused cases of each file. It exits with 1 when a result differs from
the published one, except for the cases of the table `DIFFERENT` in the
script, each with its reason: a JWS with an empty payload, which is no JWT; a
key whose `alg` is not that of the token or no algorithm; and an RSA key with
the ROCA weakness, which the gem does not look for. When it cannot reach a
site, it says `skipped` and exits with 0. `SIGNATURE_VECTORS_DIR=DIR` reads
the files from `DIR` instead.

Two kinds of cases are not compared with the published result as it is. For
the 14 cases with an HMAC key whose published result is `valid`, the script
expects a refusal, because the gem has no HMAC. The published result of 30
cases is `acceptable`, which leaves it to the implementation: the script
expects a refusal for the 8 with an Ed25519 key of small order, which `Keys`
leaves out, and does not compare the other 22 (21 with an Ed25519 key of mixed
order, one RSA signature without the NULL of its `DigestInfo`). It prints that
number.

The requests of RFC 9421 and of the draft do not go through nginx:
`test/signature/vectors_mruby.rb` gives their values to `HTTPMessage` and
`WebBotAuth` in place of `Nginx::Request`, and sets the clock. The signatures of
RFC 9421 have no tag, so a subclass there takes any signature. Its example
B.2.2 covers `@query-param`, which the module does not support, so the script
expects a refusal with `:unsupported`.

The tests of Structured Fields go to the C file of
[the random inputs](#random-inputs-for-nginxsignature), built with
AddressSanitizer and UndefinedBehaviorSanitizer (`CC` names the compiler). The
script compares whether a text is accepted, the text that the gem writes for
it, and the value of a String or a Byte Sequence. The gem reads Dictionaries
and Items. A List with one member is read as the member `a` of a Dictionary,
which runs the tests of Inner Lists; the 38 other tests with a List do not run.
Four tests have more members or parameters than the gem reads, and are refused.

`test.sh` and CI do not run it, because the suite needs no other site for its
cases. The repository holds no vector: they contain keys and tokens. Run it
after a change of `mrbgems/signature/`, also with the `mruby` of a build with
the sanitizers, and quote the result in the pull request.

## Random inputs for Nginx::Signature

`test/signature/random_inputs.rb` tests the readers of untrusted text of the
gem, base64url and the check of a JSON text (`mrbgems/signature/src/text.c`)
and Dictionaries and Items of Structured Fields (`fields.c`), with inputs that
nobody wrote by hand: random bytes, and good texts that are cut or changed in a
few places. It compiles the C file with
AddressSanitizer and UndefinedBehaviorSanitizer, without mruby and nginx, and
compares each answer with that of readers in Ruby which were written from the
RFCs and share no code with the gem.

```console
$ ruby test/signature/random_inputs.rb              # 200000 inputs, another seed each time
$ ruby test/signature/random_inputs.rb 3000000 7    # the number of inputs and the seed
```

It exits with 1 when an answer differs or a sanitizer reports something, and
prints the seed, which gives the same inputs again. `CC` names the compiler.
`test.sh` and CI do not run it; run it after a change of `text.c` or
`fields.c`.

## Soak test for memory

An nginx worker serves requests for days. Anything that a finished request
leaves behind in the worker (a GC root, a live mruby object, a timer, a file
descriptor, a connection, heap memory) adds up over the life of the worker.
The soak test sends many requests to one location per scenario and checks
that none of these grows. When `test/ci/changes.sh` gives `soak` `true`,
the author runs it locally before marking the pull request ready
([Running it](#running-it)), and the `soak` job of CI runs it again on
the x86-64 runner.

### What it measures

`test/soak/soak.rb` starts nginx (`master_process on`, one worker) for each
scenario, checks one response, sends `SOAK_WARMUP` requests, and then sends
`SOAK_N` requests in `SOAK_WINDOWS` windows (6 by default, of `SOAK_N / 6`
requests each). It takes a sample after the warmup and after each window,
seven samples by default. Before each sample it
closes all of its connections and waits (up to 5 seconds) until `stub_status`
shows that the only open connection is the one asking for it. A sample is:

| Column | Source | Pass condition |
|---|---|---|
| `gc_live` | `Nginx::Debug.stats` (below), read after `Nginx::Debug.gc` | same in all samples |
| `gc_root` | same | same in all samples |
| `fibers` | `gc_root_fibers` of the same | same in all samples |
| `arena` | `gc_arena_idx` of the same | same in all samples |
| `timers` | `timers` of the same | 0 in all samples |
| `stream_timers`, `stream_fibers` | stream counters of the same | 0 in all samples |
| `sessions` | completed TCP data sessions in `stream_sleep` | first check + warmup + completed measurement sessions |
| `fd` | entries in `/proc/<worker>/fd` | `fd` minus `up` the same in all samples |
| `up` | `connections_open` of the mock LLM (0 in a scenario without one) | at most `SOAK_CONCURRENCY`; 0 in the `abort` and `cut` scenarios and in `agent_first_byte` |
| `active` | `Active connections` of `stub_status` | 1 in all samples |
| `rss_step` | `VmRSS` in `/proc/<worker>/status` | last sample minus the one before it at most `SOAK_RSS_STEP_KB` |
| `rss_total` | same as `rss_step` | last sample minus the first at most `SOAK_RSS_TOTAL_KB` |
| `pss_slope` | `Pss` in `/proc/<worker>/smaps_rollup` | least-squares slope over all samples at most `SOAK_SLOPE_B` bytes per request (per session in `stream_sleep`) |
| `dirty_slope` | `Private_Dirty` in the same file | same as `pss_slope` |

The worker is in the same state at every sample: every request sent before it
has finished, and the only request running is `/debug/stats` itself. The
counters therefore do not depend on how many requests ran before:

- `gc_live` is the number of live mruby objects. `Nginx::Debug.gc` runs a
  full GC first, so the objects of finished requests are already freed.
- `gc_root` is the number of objects that ngx_mruby keeps from the GC, and
  `fibers` counts the fibers among them: the holder of each mrb_state
  (`src/http/ngx_http_mruby_gc_roots.h`), registered once when the state is
  opened, and the objects stored in it. The compiled code of each
  directive stays in a slot of the holder until the state is closed, and a
  handler file without `cache` puts the code of each run in the same slot
  (`src/common/ngx_mruby_code.h`). A handler stores its fiber in the
  holder when it starts and frees the slot when it ends, so the holders, the
  compiled code and the fiber of `/debug/stats` are left.
  ngx_mruby counts its own calls (see "The soak build and `Nginx::Debug`"
  below), so the check does not depend on how mruby stores the GC roots.
- `arena` is the depth of the mruby GC arena while `/debug/stats` runs. Each
  code path that saves the arena restores it.
- `timers` counts the `Nginx::Async.sleep` timers that have neither fired nor
  been deleted. No request is waiting, so there are none.
- `fd` is read after the `/debug/stats` connection closed, so it counts the
  listening sockets, the log files and nginx's own descriptors. `active` comes
  from the `/status` request, the only open connection at that time. A socket
  or file that a request leaves open adds one to them.
- `up` is the number of connections open at the mock LLM, which nginx's
  upstream keeps for the next requests. Their number is the number of
  upstream connections that were in use at the same time at the busiest
  moment so far: it can grow by one in a later window that happens to be
  busier, and each of them is also in `fd`. The soak therefore compares `fd`
  minus `up` between samples, and bounds `up` by the number of client
  connections. In the `abort` and `cut` scenarios no response ends normally,
  and in `agent_first_byte` the mock answers no request,
  so nginx keeps no connection to the mock: the soak waits (up to 5 seconds)
  until `up` is 0 and fails the sample otherwise.

`VmRSS` is not exact, so it is bounded instead of compared. The soak build
calls `malloc_trim(0)` in the full GC before each sample (see below), which
returns the free pages of the C heap; without it, VmRSS moved by up to about
1 MB in both directions between samples of a correct build, depending on
where the allocator happened to leave free memory.

`VmRSS` also counts the pages that the worker shares with the master, such
as the code of nginx and of the libraries, which come into the worker's
memory the first time it runs that code. In a correct build, `VmRSS` grew
once by 108 to 136 kB in one of the windows in most scenarios, while
`Private_Dirty` never grew by more than 32 kB from one sample to the next. Two more values come from
`/proc/<worker>/smaps_rollup`:

- `Pss` counts each page divided by the number of processes that map it, so
  a page that only the worker and the master map counts half, and a page of
  a shared library that other processes map as well counts less;
- `Private_Dirty` counts the pages that only the worker maps and has
  written to. The C heap and the heap of mruby are there, and memory that a
  request leaves allocated adds to it; a file page read in by the worker
  does not.

For each of them, the soak fits a straight line to the samples by least
squares, with the number of requests sent after the warmup as x, and checks
its slope in bytes per request. A slope uses every sample, so a leak shows
as a steady growth, while a single step changes the slope less: at the
default `SOAK_N` and `SOAK_WINDOWS`, a step of 100 kB adds at most about 6.6
bytes per request to the slope, when it comes in the third or the fourth of
the six windows, and less in the others. The values of all three,
sample by sample, are in a table printed above the result table.

The soak reads `smaps_rollup` only where the kernel gives it (Linux 4.14 or
later) and lets the reading process read it. When the soak runs as root,
nginx runs its worker as `nobody`, and the kernel lets root read the
worker's `smaps_rollup` only with `CAP_SYS_PTRACE`; a container without it
gets `EACCES`. Where it cannot be read, the soak records `-` for `Pss` and
`Private_Dirty`, prints a line that says so below the memory table, and
checks the other values as before. The `soak` job of CI sets
`SOAK_REQUIRE_SMAPS_ROLLUP=1`, which fails such a scenario instead: the job
runs as the runner's user, nginx keeps the worker under that user, and the
file is readable there.

A scenario of `test/soak/nginx.conf` also checks `Nginx::Debug` itself, once,
after its first response and before the warmup. It requests `/debug/check`,
whose code runs `Nginx::Debug.gc`, reads `Nginx::Debug.stats`, makes two
Strings that nothing references in each of the 1000 rounds of a loop, and reads
`gc_live` again before and after a second `Nginx::Debug.gc`. The scenario
fails unless `Nginx::Debug.stats` has the keys listed in "The soak build and
`Nginx::Debug`" below (with `gc_root_mruby` and `gc_root_fibers_mruby`
either both present or both absent) and only Integer values,
`Nginx::Debug.gc` returns `nil`, `gc_live` grew by 1000 or more with the
Strings, and the second full GC brought it down by 1000 or more, to at most
10 above the first read. The code makes the Strings between `GC.disable`
and `GC.enable`: with about 1000 live objects after a full GC, mruby's
incremental GC would otherwise start within the loop and free most of the
Strings before the second read. Without
this check, a `Nginx::Debug.stats` that left out a key, or a
`Nginx::Debug.gc` that freed nothing, would make every sample the same and
the soak would pass.

A scenario also fails when a response is not the expected one, when nginx does
not exit within 30 seconds of `SIGQUIT`, or when its `error.log` or stderr
contains `open socket`, `[error]`, `[alert]`, `[crit]`, `[emerg]`,
`runtime error:` or `Sanitizer`. ngx_mruby logs an exception raised in a
handler at the `error` level, and the `disconnect` client reads only its first
response, so the log is where an exception in its later requests shows. A
scenario can list lines that nginx logs at the `error` level on purpose
(`allowed_log` in `test/soak/scenarios.rb`); they are left out before the
check. The exit status is 1 when any scenario fails.

The default scenarios, each one location in `test/soak/nginx.conf`, except
`shared_dict`, which is in `test/soak/nginx.dict.conf`:

| Scenario | Handler | Client |
|---|---|---|
| `hello` | `Nginx.rputs` | keep-alive |
| `headers` | reads 3 request headers, sets 2 response headers | keep-alive |
| `var` | reads 2 variables with `Nginx::Var`, sets 1 | keep-alive |
| `filter` | `mruby_output_body_filter_code` rewrites a `return 200` body | keep-alive |
| `sleep` | `Nginx::Async.sleep 1`, then the body | keep-alive |
| `sub_request` | `Nginx::Async::HTTP.sub_request` to a location that proxies to the static location of a second server (port base + 1) | keep-alive |
| `file` | `mruby_content_handler` with a file and `cache` | keep-alive |
| `disconnect` | `Nginx::Async.sleep 50`, then the body | one request per connection, closed without reading the response |
| `shared_dict` | `incr` and `set` of keys that no request used before, with a time to live of 0.02 s, and `get`, `delete`, `keys` and an `incr` that raises; the body says whether `size` is below 2000 in the zone without `evict` | keep-alive |

and five agent proxy scenarios, each in `/v1/route`,
`/v1/responses/route` or `/v1/json_read_file` of `test/soak/nginx.agent.conf`
(see "Agent proxy scenarios" below) in front of the mock LLM:

| Scenario | Mock | Client |
|---|---|---|
| `agent_stream` | streams of 50 `content_block_delta` events (55 events) | keep-alive; every stream is compared byte for byte |
| `agent_client_abort` | writes 10 events, then holds the stream until nginx closes the connection | one request per connection: reads the head and the first 3 events, checks them, closes |
| `agent_upstream_reset` | writes 10 events, then resets the connection | one request per connection: reads to EOF and checks that the body is exactly the 10 events, without the end of the chunked body |
| `agent_responses_stream` | Responses streams of 50 `response.output_text.delta` events and `response.completed` (58 events), through `/v1/responses/route` | keep-alive; every stream is compared byte for byte |
| `agent_json_read_file` | a message, through `/v1/json_read_file`: the 64 KB body with `"model"` last goes to a temporary file, the access handler reads three values from it with `Nginx::Request#body_json`, and `proxy_pass` sends the body from the file | keep-alive; every response is compared byte for byte |

and one in `/given_up` of `test/soak/nginx.first_byte.conf`, a template of its
own because an nginx without the directive does not start with it:

| Scenario | Mock | Client |
|---|---|---|
| `agent_first_byte` | `--silent`: answers no request. `mruby_upstream_first_byte_timeout 10ms` gives each up, and `proxy_next_upstream timeout` sends it to the next server of the block, a server of the same nginx whose response takes 15 ms after its header, longer than the deadline | keep-alive; every response is compared byte for byte |

and two in `/v1/responses/events` and `/v1/responses/oversize` of
`test/soak/nginx.event.conf`, a template of its own for the same reason
("SSE event filter scenarios in the comparison" below):

| Scenario | Mock | Client |
|---|---|---|
| `agent_event_filter` | Responses streams of 50 `response.output_text.delta` events and `response.completed` (58 events). The event filter runs `agent_event_usage.rb` for `response.created` and `response.completed`, and the handler reads the usage with `Nginx::Filter::Event#json` | keep-alive; every stream is compared byte for byte |
| `agent_event_oversize` | the same streams through a filter with `max_size=1k`, below the data of `response.completed`, which reaches the client without Ruby; the `info` line that nginx logs for it is below the `warn` of the soak's error log | keep-alive; every stream is compared byte for byte |

and two in `/v1/finish` and `/v1/finish_slow` of
`test/soak/nginx.event_change.conf`, a template of its own because an nginx
whose event filter does not know the parameter `change` does not start with
it:

| Scenario | Mock | Client |
|---|---|---|
| `agent_event_change` | Messages streams whose first 30 events the mock writes before it holds the stream. The event filter with `change` runs `agent_event_finish.rb` for each `content_block_delta`: it replaces the data of 19 of them, and ends the response at the 20th with three last events (`Nginx::Filter::Event#finish`). nginx then closes the connection to the mock | keep-alive; every stream is compared byte for byte |
| `agent_event_change_slow` | the same in a location with `sendfile_max_chunk 512`: nginx writes 512 bytes in one turn of its event loop, so that output waits in the filters when the response ends | keep-alive; every stream is compared byte for byte |

and one in `/v1/read` of `test/soak/nginx.body_reader.conf`, a template of
its own for the same reason ("Body reader scenarios in the comparison"
below):

| Scenario | Mock | Client |
|---|---|---|
| `agent_body_reader` | a message for the 2 KB body of `proxy_plain_2k`, 229 bytes with its `Content-Length`. The body reader keeps it and, at its last byte, runs `agent_body_usage.rb`, which reads the usage with `Nginx::Filter::Body#json`, sets two variables, and raises when the answer has no usage | keep-alive; every response is compared byte for byte |

and one in `/v1/messages` of `test/soak/nginx.reference.conf`, which runs
the reference agent proxy of `examples/agent-proxy/` ("Reference agent
proxy scenario in the comparison" below):

| Scenario | Mock | Client |
|---|---|---|
| `reference_stream_50` | provider a of the example: Messages streams of 50 `content_block_delta` events (55 events) for a 2 KB body with `"model": "mock-claude-large"` | keep-alive with the key `local-key-team`; every stream is compared byte for byte, and the response has the credential of provider a |

Keep-alive clients are `SOAK_CONCURRENCY` connections, each sending its next
request after reading the response; every response is checked. The
`disconnect` client sends bursts of 16 requests per thread every 100 ms, which
keeps the number of requests open at once the same in every window. The
`agent_client_abort` (mode `:abort`) and `agent_upstream_reset` (mode
`:cut`) clients are `SOAK_CONCURRENCY` threads, each sending one request per
connection and checking what arrives.

### Agent proxy scenarios

`test/soak/nginx.agent.conf` is a configuration of its own, for the soak
test and the performance comparison. It has no mruby filter directive: one
body filter directive anywhere in an `http {}` block installs ngx_mruby's
body filter for every response of that block (as the `filter` scenario does
in `test/soak/nginx.conf`), and each chunked response, such as a stream,
would then pass it and log a notice. Its `error_log` is at `warn`. The
proxy settings are those of an agent proxy: `proxy_buffering off`,
`proxy_buffer_size 4k`, `proxy_http_version 1.1`, the client's
`Authorization` replaced by the credential that a handler picked, and an
`upstream` block with `keepalive 32`, `keepalive_requests 1000000` and
`keepalive_timeout 1h`, so that nginx does not close idle connections to
the mock during a scenario either. The handlers are in `test/soak/handlers/`:

- `agent_init.rb` (`mruby_init_worker`): the client key, credential and
  model tables;
- `agent_auth.rb` (server rewrite handler of the server `auth.agent.test`):
  looks up the client key from `Authorization` or `x-api-key` (two Hash
  lookups) and sets three variables;
- `agent_route.rb` (access handler of `/v1/route` and
  `/v1/responses/route`, with `mruby_enable_read_request_body on`):
  `JSON.parse(r.body)["model"]`, one Hash lookup, and `$agent_backend` for
  `proxy_pass http://$agent_backend`;
- `agent_json_read.rb` (access handler of `/v1/json_read`): the same with
  `r.body_json("model")` instead of `JSON.parse`;
- `agent_json_read_file.rb` (access handler of `/v1/json_read_file`, whose
  `client_body_buffer_size 16k` puts a 64 KB body in a temporary file):
  `body_json` of `model`, `max_tokens` and the role of the first message,
  then the routing of `agent_json_read.rb`.

`/v1/plain`, `/v1/route`, `/v1/json_read` and `/v1/json_read_file` proxy
to the mock's `/v1/messages`, and
`/v1/responses/plain` and `/v1/responses/route` to its `/v1/responses`.
The request bodies are Messages requests of exactly 2 KB or 64 KB, and
Responses requests of exactly 2 KB for the `responses_*` and
`agent_responses_*` scenarios (`MockLLM.request_body`, with `api:
:responses`); `"model"` is the first key of each, except in the bodies of
`json_read_last_*` and `agent_json_read_file`, which put it after the
messages (`model_last: true`), and the bodies of the streams have
`"stream": true`. The `json_read_*` scenarios of the comparison send
Messages requests of 2 KB, 64 KB, 512 KB and 4 MB. The abort and reset scenarios have no
Responses counterpart: nginx relays the bytes of either API the same way.
In each scenario with the mock (the `agent_*` scenarios and
`reference_stream_50`) the soak starts the mock (port base + 2) before
nginx, and after the last sample checks its counters: it read exactly the
requests that the soak sent (1 + `SOAK_WARMUP` + `SOAK_N`), and every one of
them ended as the scenario makes it end: written in full (the keep-alive
scenarios: `agent_stream`, `agent_responses_stream`, `agent_json_read_file`,
`agent_event_filter`, `agent_event_oversize`, `agent_body_reader` and
`reference_stream_50`),
held until nginx closed the connection or found closed while the mock was
still writing (`agent_client_abort`), held until nginx closed the connection
(`agent_first_byte`, `agent_event_change` and `agent_event_change_slow`), or reset (`agent_upstream_reset`).
The mock's output goes to `logs/mock.<scenario>.log`.

`agent_upstream_reset` allows two lines at the `error` level, both about the
upstream connection of `/v1/messages` at the mock: `recv() failed (104:
Connection reset by peer)` (nginx logs errors of upstream connections at the
`error` level, and those of client connections at `info`), and `upstream
prematurely closed connection`, which nginx logs for an upstream that closes
in the middle of a response in unbuffered mode. In the runs so far only the
first appeared, with "while reading upstream" or "while sending to client"
as the action. `agent_client_abort` logs nothing at `warn` or above.

`agent_first_byte` allows the line `upstream timed out (110: Connection timed
out) while reading response header from upstream` of the attempt that each
request gives up. The next server is a server of the same worker, and its
header takes a few turns of the worker's event loop after nginx chose it.
nginx arms the deadline from its cached time, which can be earlier than that
moment. With a deadline of 2 ms, a busy machine gave up all eight attempts at
that server, and the request got 504 (the nightly run 49940202964 of
`test.yml` on the x86-64 runner, and runs in an `ubuntu:22.04` container on
linux/arm64). The deadline is 10 ms, and the block still lists that server
eight times for a moment in which the system does not run the worker: in a
run of 22001 requests in an `ubuntu:22.04` container on linux/arm64
(2026-12-20), 6 attempts at it were given up, all in the same second, and
every request had its response. The response of that server sends its first
1 KB at once and the rest 15 ms later (`limit_rate 64k`), so it takes longer
than the deadline after its header.

### TCP stream sleep

`stream_sleep` is part of the default soak and performance comparisons.
It opens one TCP connection per session, waits 1 ms in
`Nginx::Stream::Async.sleep`, receives exactly `stream slept`, and reads EOF.
The shared client bounds the whole exchange at 30 seconds in the soak and
120 seconds under callgrind. It rejects short,
extra or reset responses. It does not use HTTP framing or a persistent session.

`test/soak/nginx.stream.conf` uses the existing three-port range: the base
port is HTTP control, base + 1 is the TCP scenario, and base + 2 is stream GC
control. This scenario has no HTTP backend or model API mock. The soak's
`sessions` column counts completed data sessions, including the first check
and warmup; `requests` still counts HTTP control requests. Other scenarios
show `-` in `sessions`.

Before warmup, the soak observes one `stream_timers` and one `stream_fibers`
while a control session waits for 250 ms. That session runs `GC.start` in the
same stream VM and returns `stream gc complete` through EOF. Both counters
must return to zero. Before each memory sample, the driver waits for zero,
runs that GC control session and waits for zero again. Every sample requires
both counters to be nonnegative Integers and zero; missing values fail.
Their columns are also printed for the HTTP scenarios.

HTTP and stream have separate mruby states. `Nginx::Debug.gc` and `gc_live`
on the HTTP control endpoint describe the HTTP state; they do not collect or
count the stream VM's live objects. The stream control session collects that
VM before the worker RSS sample. The existing RSS thresholds remain unchanged.

The performance driver never calls the stream GC control server. Its
`stream_sleep` row divides instructions by completed TCP sessions, and the
window must contain exactly `PERF_N` calls to `ngx_stream_mrb_start_fiber`.
HTTP control wakes do not count as stream sessions. The existing report/JSON
field names retain `request`, but their unit is a session for this row.
The report header names both units; each JSON result adds `unit` (`session`
or `request`).
`ruby_calls` includes HTTP and stream fiber starts. GC exclusion and the
3% warning / 5% failure thresholds are unchanged.

`test/build_release.sh` builds both measured checkouts with `--with-stream`.
After updating it, run the soak and comparison without `ONLY_RUN`: the build
stamp detects the changed configure options and rebuilds. Production builds
and the ordinary integration-suite configuration are unchanged. The scripts
run `ruby test/soak/tcp_client_test.rb` before building; its local peers check
response bytes, EOF, timeout, reset and required counter values without nginx.

### The soak build and `Nginx::Debug`

`test/soak/run.sh` builds with `test/build_release.sh` in `build_soak/` (see
"Release builds" below): nginx and ngx_mruby with `-O2 -g`, without
`MRB_GC_STRESS` and without `--with-debug`, and with the gems of
`build_config.rb` at the commits of `build_config.rb.lock`. It adds two
defines. ngx_mruby is compiled with
`-DNGX_MRUBY_DEBUG_STATS`, and mruby with `-DMRB_USE_MALLOC_TRIM`, so
`mrb_full_gc()` also calls `malloc_trim(0)`. mruby runs a full GC only when
it is asked to (`GC.start`, `Nginx::Debug.gc`) or in rare cases (an
incremental GC that finds too many objects, a failed allocation), so the
worker behaves as without it between samples.

`-DNGX_MRUBY_DEBUG_STATS` adds the class `Nginx::Debug`. The default build
of `build.sh` does not have it. `test.sh` defines it for the integration suite,
including the repeated HTTP sleeps described above.

- `Nginx::Debug.gc` runs a full GC (`mrb_full_gc`) and returns `nil`.
- `Nginx::Debug.stats` returns a Hash with these Symbol keys:
  - `gc_live`: `mrb->gc.live`.
  - `gc_root`: the objects that ngx_mruby keeps from the GC, one per call,
    in the whole nginx process: the objects registered with
    `mrb_gc_register()` and not yet unregistered (the holder of each
    mrb_state, see `src/http/ngx_http_mruby_gc_roots.h`), and the objects
    that `ngx_mrb_gc_roots_add()` stored in a holder and
    `ngx_mrb_gc_roots_remove()` has not released, among them the compiled
    code of each directive, which stays in its slot until the state is
    closed (`src/common/ngx_mruby_code.h`). Those of the http module
    and those of the stream module are counted together. Immediate
    values are not counted, because mruby does not register them. The value
    is negative when ngx_mruby released more than it kept.
  - `gc_root_fibers`: the fibers among the objects counted in `gc_root`.
  - `gc_arena_idx`: `mrb->gc.arena_idx`.
  - `timers`: the `Nginx::Async.sleep` timers that have neither fired nor
    been deleted.
  - `stream_timers`: the same for `Nginx::Stream::Async.sleep`, in the
    stream module.
  - `stream_fibers`: the fibers of stream handlers that are kept in the GC
    root holder of the stream module's mrb_state: those that slept and have
    neither ended nor had their session end. They are also counted in
    `gc_root_fibers`. The `stream_sleep` scenario observes them while a
    session waits and requires zero after it ends. Every soak sample checks
    both stream counters and prints them in its table.
  - `gc_root_mruby` and `gc_root_fibers_mruby`: the length of mruby's own
    `_gc_root_` array in the mrb_state of the http module, and the fibers in
    it. mruby 3.x and 4.0 create that array at the first `mrb_gc_register()`
    of the mrb_state; mruby 4.1 keeps the GC roots in `mrb->gc.root`
    instead, and the two keys are then left out. Unlike `gc_root`, they
    include the objects that mruby and the gems register, and they do not
    include the objects in the holders: the array has the holder of the
    http module, not the fibers in it. The soak test does not check them:
    they are there to compare with `gc_root` on the mruby versions that
    have the array.
- `Nginx::Debug.request_pool` returns a Hash with the Symbol keys
  `blocks`, the number of memory blocks of the request's pool, and
  `large`, the number of its large allocations that are not freed. It
  raises outside a handler or filter of a request. The event filter case
  (`test/t/cases/event_filter.rb`) reads it after the 100th listed event
  of a long stream and at its last event, and requires both to be equal,
  so that a run of the event filter that takes memory from the pool per
  event fails the suite.

`gc_root` and `gc_root_fibers` do not read the GC roots from mruby, because
mruby 4.1 no longer keeps them in the `_gc_root_` array: a count read from
the array would be 0 in every sample, and the soak would pass without
checking anything. ngx_mruby stores its fibers in the holder of the
mrb_state, which `src/http/ngx_http_mruby_core.c` counts in
`ngx_mrb_gc_roots_add()` and `ngx_mrb_gc_roots_remove()`. With
`-DNGX_MRUBY_DEBUG_STATS`, `src/http/ngx_http_mruby_debug.h` defines
`mrb_gc_register` and
`mrb_gc_unregister` as macros that call the mruby function and then count
the call, so every call in a source file that includes the header is
counted, including a call added later. A `.c` file in `src/http/`,
`src/stream/` or `src/common/` that calls either function must therefore include
`ngx_http_mruby_debug.h`; `test/soak/run.sh` checks this before it builds
and stops otherwise. Without the define, the header defines no macro and the
calls go to mruby directly.

### Running it

The driver reads `/proc` and needs Linux and CRuby 3.0 or later. On other
systems, run it in a container, for example:

```console
$ docker run --rm --cap-add SYS_PTRACE -v "$PWD":/work -w /work ubuntu:22.04 sh -c 'apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y build-essential rake ruby bison git gperf wget ca-certificates zlib1g-dev libpcre3-dev libssl-dev >/dev/null && sh test/soak/run.sh'
```

On Linux:

```console
$ sh test/soak/run.sh                                  # build, then run the default scenarios
$ ONLY_RUN=1 sh test/soak/run.sh                       # run without building
$ ONLY_RUN=1 SOAK_SCENARIOS=sleep,disconnect SOAK_N=100000 sh test/soak/run.sh
```

The first run takes a few minutes (it clones the gems and builds mruby and
nginx); the scenarios themselves take about three minutes (the `agent_*`
ones about 130 seconds of it, 84 of them `agent_first_byte`, whose requests
take about 30 ms each for the deadline of 10 ms and the 15 ms of the
response, and 9 each `agent_event_filter` and `agent_event_oversize`, in an
`ubuntu:22.04` container on linux/arm64, 2026-12-20, before
`agent_event_change` and `agent_event_change_slow` were added), and
`agent_json_read_file` about two minutes more: each of its
requests takes about 6 ms, with or without `body_json` in its handler, for
the 64 KB body that goes through the temporary file. The memory table has
three rows per scenario (`VmRSS`, `Pss`, `Private_Dirty`) with the value of
each sample in kB and the slope in bytes per request. The result table below
it has one row per scenario; when a value differs between samples, all the
values are shown, separated by `/`, and the reasons are listed below the
table. The logs are in
`build_soak/nginx/soak/logs/`: `error.<scenario>.log`,
`stderr.<scenario>.log`, `mock.<scenario>.log` (the mock LLM's output, for
the `agent_*` scenarios) and `soak.log` (the output of the driver).

`test.sh` stops only the nginx that it started ("Stopping nginx" above),
and its ports are not those of the soak.

| Variable | Default | Meaning |
|---|---|---|
| `ONLY_RUN` | unset | set to skip the build |
| `NUM_THREADS_ENV` | half of the CPUs | build parallelism (passed to `build.sh`) |
| `SOAK_SCENARIOS` | the default set | comma-separated scenario names |
| `SOAK_N` | 20000 | requests per scenario after the warmup |
| `SOAK_WARMUP` | 2000 | requests before the first sample |
| `SOAK_CONCURRENCY` | 8 | connections (threads, for `disconnect`) |
| `SOAK_PORT_BASE` | 12360 | port of the scenarios; the backend of `sub_request` uses the next one, the mock LLM the one after |
| `SOAK_RSS_STEP_KB` | 512 | VmRSS limit for the last window, in kB |
| `SOAK_RSS_TOTAL_KB` | 1024 | VmRSS limit from the first to the last sample, in kB |
| `SOAK_WINDOWS` | 6 | windows after the warmup (2 or more) |
| `SOAK_SLOPE_B` | 8 | limit of the slope of `Pss` and of `Private_Dirty`, in bytes per request |
| `SOAK_REQUIRE_SMAPS_ROLLUP` | unset | set to 1 to fail a scenario whose `smaps_rollup` cannot be read (the CI job does) |

### Thresholds and calibration

The two VmRSS limits were set from runs of the default scenarios on
2026-10-03 with nginx 1.31.6 on Ubuntu 22.04 (gcc 11, glibc 2.35): in a
container on aarch64, and in the CI `soak` job on x86_64. The values are the
largest over all scenarios and runs of a row:

| Runs | Growth in the last window | Growth from the first sample |
|---|---|---|
| aarch64, 3 runs, `SOAK_N=20000`, without `MRB_USE_MALLOC_TRIM` | +144 kB | +212 kB (drops down to -1076 kB) |
| aarch64, 1 run, `SOAK_N=100000`, without `MRB_USE_MALLOC_TRIM` | +288 kB | +3396 kB (`disconnect`) |
| aarch64, 10 runs, `SOAK_N=20000` | +112 kB (`sub_request`) | +204 kB (`sleep`) |
| aarch64, 1 run, `SOAK_N=100000` | +68 kB (`file`) | +160 kB (`file`) |
| x86_64 (CI), 4 runs, `SOAK_N=20000` | +144 kB (`filter`) | +236 kB (`sleep`) |
| aarch64, 3 runs, `SOAK_N=20000`, the `agent_*` scenarios (2026-10-04) | +28 kB (`agent_stream`) | +32 kB (`agent_upstream_reset`) |
| x86_64 (CI), runs 37152930938 and 37156005549, `SOAK_N=20000`, the `agent_*` scenarios (2026-10-04) | +16 kB (`agent_stream`, `agent_client_abort`) | +84 kB (`agent_stream`, `agent_client_abort`) |

Without `malloc_trim(0)`, the `disconnect` scenario at `SOAK_N=300000` moved
by +2832, -788 and +1088 kB from window to window, which is over a 512 kB
limit for the last window, although its counters stayed the same and it grew
less in all than at `SOAK_N=100000`. With it, the largest growth is 144 kB in
the last window and 236 kB in all. The default limits, 512 kB for the last
window and 1024 kB in all, are about 3.5 and 4.3 times these. The limit for
the last window is the looser one because one window of a shared CI runner
grew by 144 kB; the limit in all finds leaks of about 50 bytes per request
or more: a smaller one stays under 1024 kB over the 20000 requests of the
default `SOAK_N`. For comparison, a build that leaks 4 kB per request grows
by about 13 MB per window of the default `SOAK_N` and `SOAK_WINDOWS`. These
runs had three windows; with six, the last window has half as many
requests, and the 512 kB limit for it is looser still.

The limit of the slopes of `Pss` and `Private_Dirty` was set from runs of the
default scenarios on 2026-11-25 with nginx 1.31.8 on Ubuntu 22.04 (gcc 11,
glibc 2.35, Linux 6.12) in a container on aarch64, as a user other than root,
with the default `SOAK_WINDOWS` of 6, and checked against the `soak` job of
CI on x86_64 ([run 45584255847](https://github.com/matsumotory/ngx_mruby/actions/runs/45584255847)). The values are the
smallest and the largest slope over all scenarios and runs of a row, in
bytes per request:

| Machine | `SOAK_N` | Runs | `Pss` | `Private_Dirty` | `VmRSS` (not checked) |
|---|---|---|---|---|---|
| aarch64 | 20000 | 5 | -3.8 to +2.5 | -1.6 to +0.5 | -1.1 to +8.4 |
| aarch64 | 100000 | 1 | -0.3 to +0.3 | -0.2 to +0.1 | -0.2 to +1.4 |
| x86_64 (CI) | 20000 | 1 | -1.1 to +1.2 | -1.1 to +1.2 | -0.7 to +8.2 |

The `VmRSS` slope is shown for comparison only: its one-time growth of
about 120 kB in the middle of a run alone gives a slope of about 8 bytes per
request. The limit, 8 bytes per request, is about 3 times the largest `Pss`
slope and 6.7 times the largest `Private_Dirty` slope. `Private_Dirty`
grew by at most 32 kB from one sample to the next in these runs; a single
step of about 120 kB in the third or the fourth window would reach the
limit on its own. It finds a leak of 8
bytes per request or more at the default `SOAK_N`, about 6 times smaller
than the leaks that the `VmRSS` limit in all finds. In a build changed to
leak one `malloc(16)` (a 32-byte chunk of the C heap, written to) each time
an HTTP handler runs, the slopes of `Pss` and `Private_Dirty` were 34.6 to
85.2 bytes per request and failed all 12 HTTP scenarios; in 9 of them,
`VmRSS` stayed within both of its limits (it grew 704 to 788 kB in all).
`stream_sleep`, which runs no HTTP handler, passed. Raise `SOAK_N` to look
for smaller leaks: the noise of the slopes falls with it.

### Adding a scenario

1. Add a location to `test/soak/nginx.conf` (and a handler file to
   `test/soak/handlers/` if it uses one). Use `__SOAK_HANDLERS__` for the path
   of that directory and `__SOAK_BACKEND_PORT__` for the second server. A
   scenario behind the mock LLM goes to `test/soak/nginx.agent.conf`
   instead, with `__SOAK_MOCK_PORT__` for the mock.
2. Add a `Scenario` to `SCENARIOS` in `test/soak/scenarios.rb` with the
   path, the request headers, the expected body and response headers, and
   the mode (`:keepalive`, `:disconnect`, `:abort` or `:cut`). A scenario of
   the agent template also sets `conf: 'nginx.agent.conf'`, the request
   method and body, and `mock:` with the options of the mock (`[]` for the
   defaults); the comment at the top of that file lists the fields.
3. Add its name to `DEFAULT_SCENARIOS` in `test/soak/soak.rb`, run the soak
   three times, and check that all counters stay the same and that VmRSS
   and the slopes of `Pss` and `Private_Dirty` stay within the limits. If a counter keeps growing, the scenario has
   found a problem: do not raise a limit or drop the comparison to make it
   pass. Report it as described in `SECURITY.md` when it may be a
   vulnerability.
4. A `:keepalive` scenario can also be measured by the performance
   comparison (below): add its name to `DEFAULT_SCENARIOS` in
   `test/perf/perf.rb` and run the null comparison of "Thresholds and
   calibration" there.

## Images and the source tarball

The v3 releases publish images on GHCR and attach a source tarball
([Installing the image](../install/README.md#installing-the-image) and
[Building from the source tarball](../install/README.md#building-from-the-source-tarball)
in the install guide). v2 publishes neither. The files:

| File | What it does |
|---|---|
| `dist/make_tarball.sh COMMIT VERSION OUT_DIR` | Makes `ngx_mruby-VERSION.tar.gz`: `git archive` of the commit without the pictures of the home page (`export-ignore` in `site/src/home-page/.gitattributes`, which the source archives of GitHub follow as well: they are tens of megabytes that no build of ngx_mruby needs), each third-party gem of `build_config.rb.lock` as a git repository that holds its locked commit in `mruby/build/repos/<build>/`, and the hiredis of mruby-redis at the tag and commit of its `mrbgem.rake` in `mruby/build/host/mrbgems/mruby-redis/`. mruby's build and the gem then find their checkouts and clone nothing. `bundled_sources.json` at the top lists the bundled sources with their repositories, licenses and license files, their commits or versions where they are known, and whether the modules contain them (`linked`). Needs git, ruby, GNU tar and access to GitHub |
| `dist/vendored_sources.json` | The sources of other projects that are inside the tree of ngx_mruby or of a gem and that no lock records, with their licenses and, where they are known, their commits: Prism, mruby-onig-regexp, Onigmo and others. `make_tarball.sh` adds them to `bundled_sources.json`. A change of such a source changes its entry: the script stops when a gem of another author in `mrbgems/` has no entry, and when an entry does not fit the tree |
| `dist/Dockerfile` | Builds an image on an official nginx image (`NGINX_IMAGE`, Debian or Alpine) from a directory that holds the tarball. The builder stage installs the build requirements, gets the nginx source of the image's `NGINX_VERSION` (`dist/fetch_nginx.sh`, which checks its signature against the keys of the nginx developers), and runs `dist/build_modules.sh` with `RUN --network=none`, so a source that the tarball lacks fails the build |
| `dist/build_modules.sh` | Configures nginx with the arguments of `nginx -V` of the image plus `--add-dynamic-module` for NDK and ngx_mruby, builds mruby as the release builds do (`-O3 -g`, no `MRB_GC_STRESS`) and runs `make modules` |
| `dist/check_image.sh IMAGE VERSION` | The check of an image before it is pushed: `ldd` of both modules finds every library in the image, `/etc/nginx/nginx.conf` starts with the two `load_module` lines and `nginx -t` passes, and nginx started with a server of the script answers `Nginx.module_version` from `mruby_content_handler_code` and from a variable that `mruby_set_code` sets through NDK. `bundled_sources.json` in the image lists what the default build links into the modules, and the image has every license file that it names. The version is compared without its pre-release part, as `MODULE_VERSION` is written |
| `dist/sbom_add_bundled.rb` | Adds the sources that the modules contain (mruby, Prism, NDK, the gems, hiredis, Onigmo and others), from `bundled_sources.json`, to the SPDX SBOM that syft makes from the image: syft lists only the packages of the base image, since nothing in the image's package databases names what the modules compiled in |

These checks show that the modules load and answer in their image; they
do not test ngx_mruby. The suite does: its dynamic module cell (`BUILD_DYNAMIC_MODULE`)
builds NDK as a dynamic module too, with the make variable
`NDK_CONFIG_ADD_MODULE_OPT_NAME=--add-dynamic-module`, and loads
`ndk_http_module.so` before `ngx_http_mruby_module.so`, as the images do.
The helpers of the suite that start an nginx of their own take the same
lines from `test/t/cases/_dynamic_modules.rb`. `build.sh` still links NDK
into nginx, and `ngx_http_mruby_module.so` then takes NDK's symbols from
the nginx binary. `NDK_LINKED=1 BUILD_DYNAMIC_MODULE=1 sh test.sh` builds
that layout: it leaves the make variable at `--add-module`, and the test
configuration and the helpers load `ngx_http_mruby_module.so` alone. The
cells of a pull request keep NDK as a dynamic module, the layout of the
images; one cell of the full matrix, nginx 1.31.11 with the dynamic module,
runs with `NDK_LINKED` (nightly, on a tag, with the label `full-matrix`
and on "Run workflow"). After the install, `test.sh` reads from `nginx -V`
how nginx was configured to add NDK, and stops when that is not what the
run asks for, which a build directory configured the other way can give
when the build did not configure nginx again: it says to remove
`objs/Makefile` and run it without `ONLY_BUILD_NGX_MRUBY`. A run with the
other value of `NDK_LINKED` in the same `build_dynamic/` leaves the
`ndk_http_module.so` of the earlier run in the install directory; with
`NDK_LINKED` the configuration and the helpers do not load it.

The workflows. Both run on a ready pull request to `next` that changes
`dist/` or one of the two workflow files, and build and check there without
publishing. `tarball.yml` also runs when the pull request changes a file
that decides what the tarball must carry to build without network:
`build_config.rb`, `build_config.rb.lock`, an `mrbgem.rake` under
`mrbgems/` (a gem there can add a dependency that the build would clone),
or `load_gems.rb`, `command.rb` and `lockfile.rb` of `mruby/lib/mruby/`,
which clone the gems and read the lock; and when it changes Prism or a gem
of another author in `mrbgems/`, which `dist/vendored_sources.json` lists.
Its one job builds the builder
stage without network, so a change that makes the build download
something fails in the pull request instead of on the day of a release.
`images.yml` keeps its narrower filter, since its eight cells take longer.
A draft runs nothing.

- `images.yml`: the cells are the newest nginx of `nginx:mainline` and
  `nginx:stable` when the run starts, on Debian and Alpine, for `amd64` (on
  `ubuntu-24.04`) and `arm64` (on `ubuntu-24.04-arm`), eight in all, each
  on the base image by its digest. The job `source` gets the tarball: on a
  tag, the asset of its release, after `gh attestation verify` with the
  tarball workflow and the commit of the tag, and a release without the
  tarball fails the job; in a pull request and on a branch, it makes it from
  the checkout.
  Each job `build` builds its cell into an archive in the OCI
  layout (the docker exporter of buildx with OCI media types), loads it, checks
  it with `dist/check_image.sh` and makes its SBOM. On the push of a `v3.*`
  tag, and on "Run workflow" on a tag with the input `publish`, the jobs
  `publish` (each image pushed by its digest with `skopeo`, its provenance
  and its SBOM attested and pushed to GHCR), `manifest` (the manifest list
  of the two architectures for each tag, and the tags that move for the
  newest release without a pre-release part) and `attest-lists` (the
  provenance of each list) run. `manifest` reads which release is the newest
  right before it moves the tags, and the `manifest` jobs of all tags run
  one after another, so that a run of an older release does not move them
  back. The inputs `lines` and `libcs` of "Run
  workflow" select cells, for the rebuilds of the images of a release on a
  new base image.
- `tarball.yml`: makes the tarball and builds the builder stage of
  `dist/Dockerfile` from it on `nginx:mainline`, which runs the build
  without network. "Run workflow" on `next` with the input `release`, the
  tag of a draft release, then runs the job `attach`: it stops unless the
  draft targets the commit of the run and is marked as a pre-release exactly
  when its tag is one, attests the tarball and uploads it to the draft ("The GitHub release" in
  [docs/releases/README.md](../releases/README.md)).

The jobs that build and check have `contents: read` only (`source` also
`attestations: read`, to verify the asset). The write permissions
(`packages: write`, `id-token: write`, `attestations: write`, and
`contents: write` for the upload) are only on `publish`, `manifest`,
`attest-lists` and `attach`. The first three have `if:
needs.plan.outputs.publish == 'true' && github.event_name !=
'pull_request'`, and `attach` runs only on "Run workflow": a pull request from a branch
of this repository keeps the write permissions that its jobs declare, so
the jobs decide this, not the event. The workflows use `GITHUB_TOKEN` and
no other secret, and actions pinned by commit, as zizmor checks.
`actions/attest` runs with `create-storage-record: false`, because the
storage records need the permission `artifact-metadata: write`, which a
repository of a personal account has no use for.

Both workflows exist only on `next`, and GitHub dispatches a workflow only
after another trigger ran it once. The ready run of #926, the pull request
that added them, was that first run.

Before a pull request that changes these files is marked ready, its author
runs, from a checkout of the head (on macOS, the tarball in a Linux
container, since the script needs GNU tar):

```sh
sh dist/make_tarball.sh HEAD 3.0.0-dev .claude/tmp/dist/ctx
for base in nginx:mainline nginx:mainline-alpine nginx:stable nginx:stable-alpine; do
  docker build -f dist/Dockerfile --build-arg NGINX_IMAGE=$base \
    --build-arg NGX_MRUBY_VERSION=3.0.0-dev -t ngx-mruby-dist:${base#nginx:} .claude/tmp/dist/ctx
  sh dist/check_image.sh ngx-mruby-dist:${base#nginx:} 3.0.0-dev
done
```

On Apple silicon these are the `arm64` cells. The `amd64` cells build in
the same way with `--platform linux/amd64` under emulation, which is
slower, and the run of the pull request builds all eight on their own
runners. zizmor runs as in [Static analysis of the
workflows](#static-analysis-of-the-workflows), and `sh
test/ci/changes_test.sh` for a change of `test/ci/`.

What a pull request does not run (the tags that move, a tag whose release
has no tarball, the check of the draft, and the comparison of
`image_rebuilds.sh`) has tests of its own, which run the shell of those
steps with fake `docker`, `gh` and `curl`. No CI job runs them: the author of
a change of `images.yml`, `tarball.yml` or `image_rebuilds.sh` runs them
before the pull request is marked ready. They need Ruby, bash 4 or newer,
git and jq, so on macOS they run in a Linux container:

```sh
ruby .github/scripts/test_release_workflows.rb
```

## Release builds

`sh test/build_release.sh SOURCE_DIR BUILD_DIR` builds nginx with ngx_mruby
as a static module with release-like options: nginx and ngx_mruby with
`-O2 -g`, mruby with the flags of its gcc toolchain (`-O3 -g`), without
`MRB_GC_STRESS` (which `test.sh` adds) and without `--with-debug`, and with
the gems of `build_config.rb` at the commits of a gem lock (below). The soak
test and the performance comparison
build with it, each in directories of their own, so that their options do
not mix:

| Build | Directory | Options added |
|---|---|---|
| soak (`test/soak/run.sh`) | `build_soak/` | `-DNGX_MRUBY_DEBUG_STATS` for ngx_mruby (`RELEASE_CC_OPT`), `-DMRB_USE_MALLOC_TRIM` for mruby (`NGX_MRUBY_CFLAGS`) |
| perf (`test/perf/run.sh`, `test/perf/compare.sh`) | `build_perf/head/`, `build_perf/base/` | none: both defines add code to the process under measurement |

`SOURCE_DIR` is the checkout to build, and its own build files are used
(`build.sh`, `configure`, `build_config.rb`, ...), so the base of a pull
request is built the way it builds itself. The script copies the sources to
`BUILD_DIR/tree`, runs `build.sh` there and installs nginx to
`BUILD_DIR/nginx`, so the `build/` directory, `mruby/build` and the generated
`Makefile`, `config` and `mrbgems_config` of `test.sh` are not touched. The
build is always a static module built from its own nginx source with the
system OpenSSL, so the script ignores `BUILD_DYNAMIC_MODULE`, `NGINX_SRC_ENV`
and `OPENSSL_SRC_VERSION`. The nginx source is downloaded to
`BUILD_DIR/tree/build/`; when nginx.org is unreachable, put it there as
described in `AGENTS.md`.

The third-party gems are built at the commits of the `build_config.rb.lock`
committed in `SOURCE_DIR` (see "Gem commits" in `docs/install/README.md`), or
of the lock that `RELEASE_GEM_LOCK` names when it is set and not empty.
`test/soak/run.sh` and `test/perf/run.sh` pass `RELEASE_GEM_LOCK` on from
the environment, so `RELEASE_GEM_LOCK=/path/to/other.lock sh
test/soak/run.sh` builds other commits without a change to the checkout. A
checkout that has no lock (one from before the lock was committed) gets the
head of each gem's branch on its first build. rake writes the commits it
built to `BUILD_DIR/tree/build_config.rb.lock`.

Later runs update the copy and rebuild only what changed:

- A file is written to the copy only when its content differs, and it gets
  the time of the copy, not that of `SOURCE_DIR`. A checkout made with
  `git archive` has the time of the commit, which can be older than the
  objects of the last build, and make would not rebuild it.
- Files that no longer exist in `SOURCE_DIR` are removed from the copy.
- make does not track the headers in `src/` and `dependence/`, so when one
  of them changed, the `.c` files there are touched.
- Files are overwritten in place, not removed and created again. With the
  sources on a case-insensitive file system shared with a container (Docker
  Desktop on macOS), rake loads mruby's `Rakefile` as `rakefile`, and after
  the file had been removed and created again, a second run in the same
  container failed with `LoadError: cannot load such file -- .../rakefile`.

make and rake do not notice every change, though: the objects of a removed
source or a dropped gem stay in `libmruby.a`, and nginx's configure does not
run again. The script therefore records these inputs in
`BUILD_DIR/build_stamp`: the mruby tree (its git tree id when `SOURCE_DIR` is
the top of a git work tree, else a checksum of its files without
`mruby/build` and `mruby/bin`, the output of the `test.sh` build), the file
names under `mrbgems/`, checksums of `build_config.rb`, `config.in`,
`configure`, `Makefile.in`, `build.sh`, `nginx_version` and
`fetch_source.sh`, `NGX_MRUBY_CFLAGS` (passed to mruby, as with `test.sh`), the
nginx configure options and the gem lock of the build. When the stamp
differs from that of the last build, mruby and nginx are built from scratch,
with new clones of the gems; the downloaded nginx source is kept. The new
clones matter when only the lock changed: rake checks an existing clone out
at the commit of the lock without fetching, and an older clone may not have
that commit. After a change that the stamp
does not cover, for example an uncommitted change under `mruby/` (the git
tree id is that of the commit), reset the build by hand with
`rm -rf build_soak` (or `build_perf`).

## Performance comparison with callgrind

A change to the request path can make every request do more work without
failing any test. The performance comparison counts the instructions that
nginx executes per request (callgrind's `Ir`) in the base and the head of a
pull request, both release builds, and reports the change per scenario.
Instruction counts do not depend on the speed or the load of the machine, so
the comparison works on shared CI runners, whose throughput varies by more
than 30% (section 3.7 of `docs/proposals/v3-plan.md`). They do not show cache misses, branch mispredictions
or the time spent in the kernel: they measure how much work the user-space
code of nginx, ngx_mruby, mruby and the C library does for a request.

### What it measures

The HTTP scenarios are those of the soak test that use keep-alive clients:
`hello`, `headers`, `var`, `filter`, `sleep`, `sub_request` and `file` (see
the table in "Soak test for memory"), `match`, a content handler that matches
the path with a regular expression once and writes `$1`, `sub_request_post`,
a rewrite handler that calls `Nginx::Async::HTTP.sub_request` with `method:`,
`body:` (a `POST` of 2 KB) and `headers:` (two), to a location that proxies
to the second server (the soak test runs these two only when
`SOAK_SCENARIOS` names them), the `dict_*` scenarios of "Shared
dictionary scenarios in the comparison" below, the agent proxy scenarios of "Agent
proxy scenarios" below, the `peer_hook_*` and `first_byte_*` scenarios of
"First-byte deadline scenarios in the comparison" below, the `json_read_*`
scenarios of "JSON body read scenarios in the comparison" below, the
`event_*` and `responses_event_filter_50` scenarios of "SSE event filter
scenarios in the comparison" below and the `body_*` scenarios of "Body reader scenarios in the comparison"
below, the `jwt_*` and `http_signature` scenarios of "JWT scenarios in the
comparison" below, plus
the TCP `stream_sleep` scenario.
`disconnect` is not measured. For each scenario, and
for the base and the head in turn, `test/perf/perf.rb`:

1. starts the mock LLM when the scenario has one, and nginx with
   `test/soak/nginx.conf` (or the scenario's template), changed to
   `master_process off`, under `valgrind --tool=callgrind --instr-atstart=no`,
   so that the startup runs without instrumentation;
2. checks one response and sends `PERF_WARMUP` requests or TCP sessions;
3. completes every TCP response through EOF, or waits until `stub_status`
   shows no open HTTP connection of the warmup, and
   switches the instrumentation on with `callgrind_control --instr=on`;
4. sends `PERF_N` requests over keep-alive and checks every response. nginx
   closes a connection after 1000 requests (`keepalive_requests`), and the
   client then opens the next one. For `stream_sleep`, it instead completes
   `PERF_N` TCP sessions, one per connection, checking exact bytes and EOF.
   The `jwt_*`, `http_signature` and `event_change_*` scenarios send a tenth of `PERF_WARMUP` and of `PERF_N`
   (`perf_divisor` in `test/soak/scenarios.rb`). The report and the summary
   of the CI job name their N, and `report.json` has it as `requests` of each
   result;
5. writes the profile with `callgrind_control --dump`, and stops nginx.

The profile of step 5 holds the cost of the requests of step 4: not the
startup, the configuration, the warmup or the exit. **Ir per request** is
its total Ir divided by `PERF_N`; for `stream_sleep` this is per completed
TCP session. The alternative, the difference of two runs
with N and 2N requests divided by N, needs three times as many requests and
adds the variation of two runs; the window of one run has nothing but the
requests in it.

callgrind_control reaches the process through valgrind's gdbserver (`vgdb`),
which does not serve a process that valgrind forked, such as an nginx
worker. With `master_process off`, the one nginx process runs the event loop
and the handlers as a worker does. When vgdb may not use ptrace to interrupt
a process that waits in `epoll_wait`, a command runs the next time the
process runs code, so `perf.rb` sends a request to `/status` (`stub_status`)
every 0.2 seconds until the command has run. Parts of these requests (two
per window in the runs so far) fall into the window.

**Ir per request without GC** leaves out the cost of mruby's garbage
collector: the inclusive cost of the calls into `mrb_incremental_gc`,
`mrb_full_gc` and `incremental_gc_run` made from outside the collector (from
`mrb_obj_alloc` and `mrb_obj_alloc_core`, the malloc wrappers, `GC.start`).
`incremental_gc_run` is the body of `mrb_incremental_gc`: where gcc inlines
`mrb_incremental_gc` into `mrb_obj_alloc_core`, the allocator calls the body,
and `mrb_obj_alloc_core` also calls `mrb_full_gc` before it adds a heap page
(`GC_ENTRIES` and `GC_ALLOCATORS` in `test/perf/perf.rb`). It is the inclusive cost that
`callgrind_annotate --inclusive=yes` prints for these functions
without a recursion suffix (`'2`), without counting twice a
full GC that `mrb_incremental_gc` runs; `perf.rb` reads it from the call
records of the profile (see the comment of `parse_profile`). The GC runs in
bursts: `mrb_obj_alloc` calls the collector when the number of live objects
passes a threshold, and one cycle (root scan and marking, then sweeping) is a
few calls. In `hello`, 20000 requests make 21 calls, about one cycle per
2000 requests, and the GC is about 6% of the total. A change that allocates a
few objects more or less per request moves the cycles against the window,
and the total moves by a share of one cycle. The number without GC does not
have that step.

**Ir per request without GC and constant lookups** (`w/o GC/const` in the
report) also leaves out the constant lookups that miss the constant cache of
mruby: the self cost of `mrb_vm_const_get` and the inclusive cost of its
calls into `iv_get` (the search of the table of each class), which is all
that it calls in the profiles of the CI runs (`CONST_LOOKUP_CALLEES` in
`test/perf/perf.rb`). A call into any other function is not subtracted,
and the line of the scenario prints it as `not subtracted: <function>
<base>/<head> Ir`: in a profile of `auth` on aarch64, callgrind shows
`mrb_vm_const_get` calling `mrb_vm_exec'2` with most of the request below
it, which the code does not do (the VM leaves functions through fibers and
non-local exits, which callgrind's call graph does not follow), and the
Ruby code of a `const_missing` would be such a call as well. Keeping such
a cost in the judged number cannot hide a change; stopping the comparison
with `ERROR` would stop the comparison before a tag, which runs on
aarch64.

`OP_GETCONST` of mruby's VM (`mruby/src/vm.c`) calls `mrb_vm_const_get`
only when its constant cache misses. The cache has 64 entries
(`MRB_CONST_CACHE_SIZE`), chosen by a hash of the address of the irep and
the position of the symbol in it, and an entry holds the constant for one
class of the method that reads it. A lookup of code that runs in methods of
one class misses for two reasons:

- Two lookups that a request makes take the same entry, and then both
  miss on every request. Whether they do depends on where the ireps were
  allocated, which can differ between two runs of the same binary. On
  #766, the head of `stream_sleep` missed 2 lookups per TCP session in two
  runs of the `perf` job and none in a third run on the same base and head
  commits (`ea3c5996e` and `e7140ba08`): `mrb_vm_const_get` and `iv_get`
  made 671 Ir more per session, +6.05% without GC, a `FAIL` of a change
  that the code did not make. The handler looks up `Nginx`, and
  `Nginx::Stream::Async.sleep` (`mrbgems/ngx_mruby_mrblib`) looks up
  `Fiber`; which two lookups shared an entry was not observed. In later
  runs on `next`, `auth` missed 2 or 3 lookups per request in both builds,
  by run.
- The whole cache was cleared, and every lookup after the clear misses
  once. `mrb_const_set`, `mrb_const_remove` and `mrb_define_const_id`
  (`mruby/src/variable.c`) and `mrb_include_module` and
  `mrb_prepend_module` (`mruby/src/class.c`) clear it, so a constant set
  in Ruby (`OP_SETCONST`, `Module#const_set`), `Module#remove_const`,
  `include`, `prepend` and `extend` do as well; `Rack.run` of
  `mrbgems/rack-based-api` calls
  `Kernel.const_set` on every request. Such misses are the cost of the
  code that clears, and do not depend on the layout.

The report counts both per request: `const_misses`, the calls of
`mrb_vm_const_get`, and `const_clears`, the calls of those functions and
of `mrb_const_cache_clear` from a function that is not one of them, so a
clear counts also where gcc inlines it into its caller. callgrind recorded
2 of them per call of `Module#const_set` on aarch64; only the counts of
the base and the head of one run are compared. A scenario
is judged on the number in the column `judged` of the report: `w/o
GC/const`, or `w/o GC` (the constant lookups counted) when its head clears
the cache more often than its base, or clears it at all and misses more
lookups than its base: a lookup that a change adds after a clear that
both builds make misses on every request as well. So the misses that a
clear causes count against the change. A head that does not clear, or
that clears as often as the base and misses no more, is judged `w/o
GC/const`; its misses come from the layout. The report prints the total, the number
without GC and the number without GC and constant lookups. A lookup misses
the cache once after its entry was taken, so a change that makes a request
look up more constants still pays for the lookups that hit (the
instructions of `OP_GETCONST` in `mrb_vm_exec`). `mrb_vm_const_get`
allocates only when it calls `const_missing`, and a GC that such an
allocation would run is left out twice.

The GC also changes the cost of the rest: after a sweep has freed many
blocks, the next `malloc` calls of the request code take longer. The window
therefore has to span many GC cycles. With `PERF_N=20000`, `hello` measured
11039 Ir per request without GC, and 11049 (+0.1%) with the window moved by
5000 requests (`PERF_WARMUP=7000`); with `PERF_N=1000` and
`PERF_WARMUP=200`, a window shorter than one cycle, it measured 10726 and
10732 in two runs (-2.8%). That is why `PERF_N` is 20000.

### Agent proxy scenarios in the comparison

These scenarios measure what an agent proxy costs per request: nginx in
front of the mock LLM (see "Mock LLM upstream"), with `test/soak/nginx.agent.conf`
(see "Agent proxy scenarios" in the soak section). The scenarios without
Ruby are the baselines of the scenarios of the same shape, so that the
difference between the two is what the Ruby adds. The last row of the table
is the nine scenarios of `test/soak/nginx.conf`, for their request
function.

| Scenario | Request and answer | Ruby per request | Request function (calls per request) |
|---|---|---|---|
| `proxy_plain_2k`, `proxy_plain_64k` | POST of a Messages body of exactly 2 KB or 64 KB to `/v1/plain` (`proxy_pass` to the mock); a JSON message | none | `ngx_http_log_request` (1) |
| `proxy_stream_plain_50`, `proxy_stream_plain_1000` | the 2 KB body with `"stream": true` to `/v1/plain`; a stream of 50 or 1000 deltas (55 or 1005 events) | none | `ngx_http_log_request` (1) |
| `responses_stream_plain_50`, `responses_stream_plain_1000` | a 2 KB Responses body with `"stream": true` to `/v1/responses/plain` (`proxy_pass` to the mock's `/v1/responses`); a Responses stream of 50 or 1000 deltas and `response.completed` (58 or 1008 events) | none | `ngx_http_log_request` (1) |
| `auth` | `proxy_plain_2k` to the server `auth.agent.test`, whose server rewrite handler `agent_auth.rb` looks up the client key and sets the upstream credential | 1 handler | `ngx_http_log_request` (1) |
| `route_json_2k`, `route_json_64k` | `proxy_plain_*` to `/v1/route`, whose access handler `agent_route.rb` parses the body with `JSON.parse` and sets the upstream block for `proxy_pass http://$agent_backend` | 1 handler | `ngx_http_log_request` (1) |
| `ruby_call_1`, `ruby_call_10` | GET of a location with 1 or 10 `mruby_set_code` variables and `return 200`; no upstream | 1 or 10 calls | `ngx_http_mruby_set_inline_handler` (1 or 10) |
| `hello`, `headers`, `var`, `filter`, `sleep`, `sub_request`, `sub_request_post`, `file`, `match` | GET of the locations of `test/soak/nginx.conf` (the table in "Soak test for memory", and for `sub_request_post` and `match` "What it measures" of "Performance comparison with callgrind"); no mock | 1 handler or filter | `ngx_mrb_start_fiber` (1) |

The scenarios of `test/soak/nginx.conf` count `ngx_mrb_start_fiber`:
`ngx_mrb_run`, which runs the Ruby code of a handler or filter, starts one
fiber for each run, and nothing else calls `ngx_mrb_start_fiber`. They do
not count `ngx_mrb_run`, because callgrind does not record its calls the
same way in every build. In the aarch64 build of `next` at `45c9e52`
(2026-10-04), it recorded a second call of `ngx_mrb_run` per request: in
`filter` as a call from `ngx_mrb_run` to `ngx_mrb_run'2`, which counts
once, and in the other six scenarios as a call from
`ngx_mrb_http_get_module_ctx.part.0` to `ngx_mrb_run'2`, although
`ngx_mrb_http_get_module_ctx` does not call `ngx_mrb_run`, so their
windows held two calls per request and failed the check. It recorded one
call of `ngx_mrb_start_fiber` per request in all seven, as in the x86_64
builds of the CI runner.

The scenarios with an upstream count `ngx_http_log_request`, which nginx
calls once for each request it ends, with or without Ruby (for a
subrequest only with `log_subrequest on`): the scenarios without Ruby have
no call of `ngx_mrb_start_fiber` to count, and all the scenarios with an
upstream count the same function. The `/status` requests that wake nginx for
`callgrind_control` also end in the window when they come after the
instrumentation was switched on, so the window may hold up to that many
calls more (2 per window in the runs so far). `mruby_set_code` reaches
`ngx_mrb_run` through a tail call of its handler, which callgrind does not
always record as a call of `ngx_mrb_run`: in an aarch64 build, one of the
ten calls per request of `ruby_call_10` showed as a call from the handler to
`ngx_mrb_start_fiber`, and `ruby_call_1` showed none. The `ruby_call_*`
scenarios therefore count the handler, which nginx calls through a pointer.

Four counts per request are printed after the table and kept in
`report.json`, but not checked: `ruby_calls`, the calls of
`ngx_mrb_start_fiber` (`ngx_mrb_run` starts one fiber per run of Ruby code,
and nothing else calls it; in the scenarios of `test/soak/nginx.conf`
the window check counts the same calls), and `non_buffered_calls`, the
calls of `ngx_http_upstream_process_non_buffered_request`, which relays an
unbuffered response. nginx calls it when the upstream connection becomes
readable and when the client connection becomes writable. One call reads
from the upstream until `recv()` would block, at most `proxy_buffer_size`
(4k) at a time, and writes what it read to the client, so the count is not
a count of 4k reads: how many calls a response takes depends on how much of
it had arrived at each call. It also differs between builds and machines:
2.00 per request for `proxy_plain_*`, `auth` and `route_json_*` in the
aarch64 container, 1.00 on the CI runner (x86_64). The third and the
fourth are `const_misses` and `const_clears`, the misses and the clears
of mruby's constant cache ("What it measures"). When a build made constant
lookups, the line also gives their Ir per request in both builds
(`const lookups <base>/<head> Ir`), and the calls of `mrb_vm_const_get`
that are not subtracted.

Each call costs Ir. On aarch64, `proxy_stream_plain_50` (`PERF_N=2000`)
with the mock writing the stream in one write, one write per event, and one
write per event 1 ms apart made 3.00, 4.96 and 109.99 calls per request and
cost 52270, 54255 and 142740 Ir per request: about 1010 Ir per call from the
first to the second, and 850 from the first to the third. With two builds,
the line of a scenario whose calls differ gives the Ir that the difference
alone makes at 1000 Ir per call (`NON_BUFFERED_CALL_IR`), as a share of the
base without GC, and from half of `PERF_WARN_PERCENT` on it says that the
change of the scenario may come from when the response arrived. For
`proxy_stream_plain_50`, about 2 more calls per request reach `WARN` and
about 3 reach `FAIL`; between the base and the head of one run, its calls
differed by 0.01 to 0.25 per request in the null changes of "Thresholds and
calibration".

The line of a scenario whose `const_misses` differ gives the Ir of those
lookups in each build (measured, not estimated), as a share of the base
without GC and constant lookups, with "not judged", and from half of
`PERF_WARN_PERCENT` on it says that more (or fewer) lookups of the head
miss the constant cache of mruby, for example `const_misses 0.00/2.00
(const_misses +2.00 per request: +671 Ir, +5.86% of base w/o GC/const, not
judged; more constant lookups of head miss the constant cache of mruby)`
for `stream_sleep` of the `FAIL` run on #766. When the head does not
clear the cache, the note shows that the addresses of the head took other
cache entries: it does not change the verdict, and a second run is not
needed for it. When the head clears the cache more often, or clears it
and misses more lookups, the line ends with `head clears the constant
cache of mruby more often: judged w/o GC` or `head clears the constant
cache of mruby and misses more lookups: judged w/o GC`, and the row is
judged with the misses counted.

First measurement, 2026-10-04: one run of `test/perf/perf.rb` on the head
build of this checkout (`next` at `f62880c` plus the harness), nginx 1.31.6,
Ubuntu 22.04 (gcc 11, valgrind 3.18.1), container on aarch64,
`PERF_N=20000`. H is `hello` in the same run, 11856 Ir per request (11158
without GC):

| Scenario | Ir/req (w/o GC) | H | `non_buffered_calls`/req |
|---|---|---|---|
| `proxy_plain_2k` | 21952 (21952) | 1.85 | 2.00 |
| `proxy_plain_64k` | 22264 (22264) | 1.88 | 2.00 |
| `proxy_stream_plain_50` | 54294 (54294) | 4.58 | 4.97 |
| `proxy_stream_plain_1000` | 432228 (432228) | 36.5 | 38.43 |
| `auth` | 49132 (46977) | 4.14 | 2.00 |
| `route_json_2k` | 109396 (106246) | 9.23 | 2.00 |
| `route_json_64k` | 1603842 (1600216) | 135.3 | 2.00 |
| `ruby_call_1` | 11404 (10737) | 0.96 | 0 |
| `ruby_call_10` | 41541 (35237) | 3.50 | 0 |

The differences between scenarios of the same shape, from that run:

- `auth` minus `proxy_plain_2k`: 27180 Ir per request (25025 without GC),
  2.3 H, for one server rewrite handler with two Hash lookups and three
  variable assignments.
- `route_json_2k` minus `proxy_plain_2k`: 87444 (84294), 7.4 H, for one
  access handler that parses a 2 KB body, plus the `proxy_pass` with a
  variable, which looks the upstream block up by name.
- `route_json_64k` minus `proxy_plain_64k`: 1581578 (1577952), 133 H. The
  62 KB more of body cost about 24100 Ir per KB without GC.
- One more Ruby call, `(ruby_call_10 - ruby_call_1) / 9`: 3349 Ir (2722
  without GC), 0.28 H.
- One more stream event without Ruby,
  `(proxy_stream_plain_1000 - proxy_stream_plain_50) / 950`: 398 Ir, with
  the `non_buffered_calls` of that run (4.97 and 38.43 per request).

The Responses streams, 2026-10-19: one run of `test/perf/compare.sh` with
the release builds of `next` at `a466688` (base) and of the head that
added the scenarios (the same binary), nginx 1.31.6, Ubuntu 22.04 (gcc 11,
valgrind 3.18.1) in a container on aarch64, `PERF_N=20000`. The base
build measured `hello` at 11618 Ir per request (11260 without GC), and:

| Scenario | Ir/req (w/o GC) | H | `non_buffered_calls`/req |
|---|---|---|---|
| `proxy_stream_plain_50` | 53674 (53674) | 4.62 | 4.27 |
| `responses_stream_plain_50` | 55710 (55710) | 4.80 | 5.65 |
| `proxy_stream_plain_1000` | 433190 (433190) | 37.3 | 37.20 |
| `responses_stream_plain_1000` | 478098 (478098) | 41.2 | 59.46 |

One more relayed Responses event,
`(responses_stream_plain_1000 - responses_stream_plain_50) / 950`, cost
445 Ir against 399 Ir for a Messages event in the same run. A delta event
of the Responses stream is 186 to 189 bytes (its `sequence_number` grows),
one of the Messages stream 121 bytes; the body of the 1000-delta stream is
215046 bytes against 121619, and it took 59.46 relay calls per request
against 37.20.

`proxy_stream_plain_1000` and `route_json_64k` took 83 and 129 seconds per
build in that run, while all the scenarios of the default set together take
about 140 seconds, so they are not in `DEFAULT_SCENARIOS`, nor is
`responses_stream_plain_1000`; name them in `PERF_SCENARIOS`. The other
agent proxy scenarios are in the default set and add about one minute per
build.

### Shared dictionary scenarios in the comparison

These scenarios measure what an operation of a
[shared dictionary](../directives/README.md#mruby_shared_dict) costs per
request. `test/soak/nginx.dict.conf` holds them, a template of its own because
an nginx without the directive does not start with it. The dictionary has 1000
entries with keys of 23 to 26 bytes. Each scenario adds one thing to the one
above it, except that `dict_incr` adds to `dict_lookup`:

| Scenario | Content handler |
|---|---|
| `dict_base` | no dictionary |
| `dict_lookup` | `d = Nginx::SharedDict["perf"]` |
| `dict_get` | `dict_lookup`, and `d.get` of a String of 16 bytes |
| `dict_incr` | `dict_lookup`, and `d.incr` of an Integer |

First measurement, 2026-11-30: the head build of #898, nginx 1.31.8, Ubuntu
22.04 (gcc 11, valgrind 3.18.1), container on aarch64, `PERF_N=20000`. The
base, without the directive, was `n/a`. The difference of `dict_get` and of
`dict_incr` from `dict_lookup` is the cost of one operation, with the String
literal of its key. The plan's target is at most 0.1 H, 1186 Ir.

| Scenario | Ir/req (w/o GC) | Difference w/o GC |
|---|---|---|
| `dict_base` | 11572 (10610) | - |
| `dict_lookup` | 12301 (11340) | +730 from `dict_base` |
| `dict_get` | 13822 (12350) | +1010 from `dict_lookup` |
| `dict_incr` | 13444 (12222) | +882 from `dict_lookup` |

The differences move with the layout of the heap: with another handler in the
`/shared_dict` location of the template, which these scenarios do not request,
the same binary measured +733, +968 and +731.

Of the 1010 of `dict_get`, the profile gives 293 to the two Strings (the
literal of the key and the result), and 192 to the walk of the tree with its
comparisons. A script that writes `Nginx::SharedDict["perf"].get` pays
`dict_lookup` as well, 1740 Ir in all: 201 of the lookup are the constant
`Nginx::SharedDict`, which mruby's constant cache does not hold (`mrb_const_get`).
A script with several operations in one handler keeps the dictionary in a
variable.

### JWT scenarios in the comparison

`jwt_es256` and `jwt_ed25519` measure a request whose access token
[Nginx::Signature::JWT](../class_and_method/README.md#nginxsignaturejwt)
verifies in the content handler (`test/soak/nginx.signature.conf`), and
`http_signature` a request whose Ed25519 signature
[Nginx::Signature::HTTPMessage](../class_and_method/README.md#nginxsignaturehttpmessage)
verifies there: it covers `@method` and `@target-uri`, and the request has no
body. The driver makes the keys, the tokens and the signature with the
`openssl` command when it starts, one set for the base and the head. A base
without the gem or the class answers 500 and is `n/a`.

First measurement, on 2026-12-23, nginx 1.31.11, an ubuntu:22.04 container on
linux/arm64 (gcc 11, OpenSSL 3.0.2, valgrind 3.18.1), `PERF_N=20000`, so 2000
requests of each scenario:

| Scenario | Ir/req (w/o GC) | in `libcrypto` | in nginx, mruby and libc |
|---|---|---|---|
| `jwt_es256` | 737736 (732109) | 617143 | 120594 |
| `jwt_ed25519` | 915772 (910166) | 808407 | 107365 |

`hello` measured 10954 (10604) in the same run. `http_signature` was measured
first with the same settings in a later run:

| Scenario | Ir/req (w/o GC) | in `libcrypto` | in nginx, mruby and libc |
|---|---|---|---|
| `http_signature` | 902811 (895804) | 794717 | 108094 |
| `jwt_ed25519` | 908618 (903158) | 800218 | 108400 |

The verification in `libcrypto` is 84 to 88 percent of the instructions, so a
change of 3 percent of the rest does not show here: `libcrypto` is the one of
the system, the same for the base and the head, and such a change is seen in
`ruby_call_10` and in the profile. The count of `libcrypto` depends on the key and the
signature, which are new in each run: four runs gave 898386 to 910166 for
`jwt_ed25519` without GC. Compare the base and the head of one run only.

At a tenth of `PERF_N`, the `jwt_*` scenarios take 17 seconds per build. The
window is long enough: the collector is called 36 times in 1000 requests, 1.3
times for `hello`, and one collection is a small part of so many
instructions.

### First-byte deadline scenarios in the comparison

These scenarios measure what
[mruby_upstream_first_byte_timeout](../directives/README.md#mruby_upstream_first_byte_timeout)
and the hook on the upstream peers cost per request.
`test/soak/nginx.first_byte.conf` holds them, a template of its own because an
nginx without the directive does not start with it. Its proxy settings are those
of `nginx.agent.conf`. It has no location with a Ruby handler and no second
server on the port, so its plain proxy costs about 400 Ir less than
`proxy_plain_2k`.

| Scenario | Request | Location |
|---|---|---|
| `peer_hook_2k`, `peer_hook_stream_50` | those of `proxy_plain_2k` and `proxy_stream_plain_50` | without the directive, in a configuration that has it in other locations |
| `first_byte_2k`, `first_byte_stream_50` | the same | with the directive and a deadline that does not end |

First measurement, 2026-11-30: the base and the head of #899, nginx 1.31.8,
Ubuntu 22.04 (gcc 11, valgrind 3.18.1), container on aarch64, `PERF_N=20000`.
"Without the directive" is the same template without the two lines of the
directive, with which the base starts as well. The Ir are per request, and no
scenario runs Ruby or the GC.

| Scenario | Base, without the directive | Head, without the directive | Head | Head against base |
|---|---|---|---|---|
| `peer_hook_2k` | 21411 | 21412 | 21457 | +46 (+0.22%) |
| `peer_hook_stream_50` | 52904 | 53390 | 53389 | +486 (+0.92%) |
| `first_byte_2k` | 21473 | 21472 | 21737 | +264 (+1.23%) |
| `first_byte_stream_50` | 52813 | 53449 | 53787 | +974 (+1.85%) |

- A request to an upstream in a location without the directive runs 46 Ir more:
  the wrapper of `peer.init`, and a handler of the log phase, of which 12 are
  its own instructions and which every request of the configuration runs.
- A request with a deadline runs 264 Ir more: the hook as above, a struct of the
  request's pool, the wrappers of `get` and `free`, and one timer that is set
  and deleted.
- The streams differ by when the response arrived
  ("Agent proxy scenarios in the comparison"): `non_buffered_calls` per request
  were 4.47 and 4.33 in the base and 4.80 and 4.85 in the head, at about 1000 Ir
  each. The head without the directive, with 4.85 and 4.83 calls, differs from
  the head by -1 and +338 Ir.

### JSON body read scenarios in the comparison

These scenarios measure
[Nginx::Request#body_json](../class_and_method/README.md#nginxrequestbody_jsonpath---object)
in `/v1/json_read` of `test/soak/nginx.agent.conf`, whose access handler
`agent_json_read.rb` routes by `r.body_json("model")` as `agent_route.rb`
does with `JSON.parse`. The bodies are Messages requests of exactly 2 KB, 64
KB, 512 KB and 4 MB (`MockLLM.request_body`): `json_read_2k`,
`json_read_64k`, `json_read_512k` and `json_read_4m` have `"model"` first,
and `json_read_last_*` of the same sizes have it after the messages. The
first call checks the whole body, so the two sets should cost the same. The
default set has the 2 KB and 64 KB scenarios; name the 512 KB and 4 MB ones
in `PERF_SCENARIOS`, with a smaller `PERF_N` (with 400, a 4 MB scenario took
14 seconds per build). A base without `body_json` answers 500, and its rows
are `n/a (base: unexpected response)`.

First measurement, 2026-12-06: the head of the PR that added the method,
nginx 1.31.8, Ubuntu 22.04 (gcc 11, valgrind 3.18.1), container on aarch64;
`PERF_N=20000` for 2 KB and 64 KB, `PERF_N=400` for 512 KB and 4 MB and for
`route_json_64k`. Ir per request without the GC:

| Size | `proxy_plain_*` | `json_read_*` | `json_read_last_*` | `route_json_*` |
|---|---|---|---|---|
| 2 KB | 21775 | 39346 | 39403 | 98495 |
| 64 KB | 22085 | 189802 | 189862 | 1592651 |
| 512 KB | - | 1280208 | 1280124 | - |
| 4 MB | - | 10000175 | 10000055 | - |

From 2 KB to 4 MB, each KB more costs about 2,430 Ir (2,427 from 2 KB to 64
KB, 2,433 above), nginx's work for the larger body included; `JSON.parse`
costs about 24,100 per KB. The padding of these bodies is ASCII in one
string, which the reader skips 8 bytes at a time: a body with many escapes or
multi-byte characters costs more per KB.

### SSE event filter scenarios in the comparison

These scenarios measure `mruby_output_event_filter` (see
[the directives](../directives/README.md#mruby_output_event_filter-and-mruby_output_event_filter_code))
on the streams of `proxy_stream_plain_*` and `responses_stream_plain_*`,
with `test/soak/nginx.event.conf`, a template of its own because an nginx
without the directive does not start with it. A base without the directive
therefore has no number, and its rows are `n/a (base: unknown directive)`.

| Scenario | Location | What the filter does |
|---|---|---|
| `event_plain_50`, `event_plain_1000` | `/v1/plain`, no filter | nothing: the baseline of the same stream (55 or 1005 events) |
| `event_scan_50`, `event_scan_1000` | `/v1/scan`, `events=not_in_the_stream` | frames every event and runs no Ruby: the C-side scan alone |
| `event_filter_50`, `event_filter_1000` | `/v1/events`, `agent_event_usage.rb` with `events=message_start,message_delta` | the scan, and Ruby for the two listed events, which reads the usage with `Nginx::Filter::Event#json` and sets two variables |
| `responses_event_filter_50` | `/v1/responses/events`, the same handler for `response.created` and the terminal `response.*` events | the same on a Responses stream (58 events); the data of `response.completed` is 1,184 bytes |

Two scenarios measure the filter with the parameter `change`, on the stream
of 50 deltas, with `test/soak/nginx.event_change.conf`, a template of its own
because an nginx whose filter does not know the parameter does not start with
it (`n/a` in the comparison, as above):

| Scenario | Location | What the filter does |
|---|---|---|
| `event_change_pass_50` | `/v1/pass`, `agent_event_text.rb` with `events=content_block_delta change` | holds each of the 50 deltas, runs Ruby for it, which reads its text with `Nginx::Filter::Event#json`, and sends it on as it came |
| `event_change_data_50` | `/v1/data`, `agent_event_replace.rb` with the same parameters | the same, and Ruby replaces the data of each delta (`#data=`) |

Their difference to `event_scan_50` is the work of 50 runs of Ruby and of
the filter that holds the events. A request of theirs runs Ruby 50 times, so
they send a tenth of `PERF_N`. Measurement of 2026-12-26, of two builds of the
same code (nginx 1.31.11, Ubuntu 22.04 with gcc 11 and valgrind 3.18.1, container
on aarch64), in Ir per request without the GC:

| Scenario | 20000 requests, two builds | 2000 requests, two builds, twice |
|---|---|---|
| `event_change_pass_50` | 565,797 and 565,756 | 566,232 to 566,704 |
| `event_change_data_50` | 1,087,955 and 1,087,869 | 1,089,044 to 1,090,263 |

The shorter window is long enough: its numbers are within 0.3 percent of those of
the longer one, and the collector is called 345 and 524 times in it. In the
`perf` job, the two scenarios took 8 of the 28 minutes of all of them with 20000
requests
([run 51503678082](https://github.com/matsumotory/ngx_mruby/actions/runs/51503678082)).

The default set has these two and the four scenarios of 50 deltas above. Name
the `_1000` ones in `PERF_SCENARIOS`, with a smaller `PERF_N` (with 4000, a
scenario took about 33 seconds per build).

Measurement of 2026-12-06: the PR that added the filter
([#931](https://github.com/matsumotory/ngx_mruby/pull/931)) after its
review, nginx 1.31.8, Ubuntu 22.04 (gcc 11, valgrind 3.18.1), container on
aarch64; `PERF_N=20000` for 50 deltas and `PERF_N=4000` for 1000. Ir per
request without the GC, and the calls of `ngx_mrb_start_fiber` per
request:

| Stream | `event_plain_*` | `event_scan_*` | `event_filter_*` | `ruby_calls` of `event_filter_*` |
|---|---|---|---|---|
| 50 deltas, 6,667 bytes, 55 events | 53383 | 106551 | 146240 | 3.00 |
| 1000 deltas, 121,619 bytes, 1005 events | 430598 | 1358112 | 1404400 | 3.00 |
| Responses, 50 deltas, 13,677 bytes, 58 events | - | - | 202284 (`responses_event_filter_50`) | 3.00 |

- The scan, `event_scan_*` minus `event_plain_*`: 53,168 Ir for 6,667
  bytes, 7.97 Ir per byte (967 per event), and 927,514 Ir for 121,619
  bytes, 7.63 Ir per byte (923 per event). On the x86-64 runner of the
  `perf` job of CI it was 8.78 Ir per byte at 50 deltas. The scan reads
  the field names and the event name byte by byte, and the value of a
  `data` line 8 bytes at a time for CR and LF. The events of the mock are
  short (about 121 bytes, of which 26 are `event: content_block_delta`),
  so the work per line weighs more than the 8-byte search: in the 50-delta
  profile, the scan function made 37,326 Ir per request and the functions
  at the start and end of each field about 7,800.
- The Ruby share, `event_filter_*` minus `event_scan_*`: 39,689 Ir at 50
  deltas and 46,288 at 1000 (3.3 and 3.9 times the 11,856 Ir of `hello`
  that the plan uses as H). It holds two runs of Ruby (about 2,700 Ir each
  without the GC, "One more Ruby call" above), the copy of the two events'
  data, and the handler: `Nginx::Filter::Event.new`, `#json`, which reads
  only the member that its path starts with, and two variables set through
  `Nginx::Var`.
- Ruby runs twice per request at both lengths, for the listed events only.
  `ruby_calls` shows 3.00 on aarch64: callgrind records a second entry of
  `ngx_mrb_start_fiber` (`ngx_mrb_start_fiber'2`, about 1,040 Ir) once per
  request, entered from the `memset` that clears the reused fiber record,
  while `ngx_mrb_fiber_init` and `mrb_fiber_new` are called twice.

### Body reader scenarios in the comparison

These scenarios measure `mruby_output_body_reader` (see
[the directives](../directives/README.md#mruby_output_body_reader-and-mruby_output_body_reader_code))
on the requests of `proxy_plain_2k` and `proxy_plain_64k`, with
`test/soak/nginx.body_reader.conf`, a template of its own because an nginx
without the directive does not start with it. A base without the directive
therefore has no number, and its rows are `n/a (base: unknown directive)`.

| Scenario | Location | What the reader does |
|---|---|---|
| `body_plain_2k`, `body_plain_64k` | `/v1/plain`, no reader | nothing: the configuration has a reader in another location, so each response passes the reader's header and body filters, which find no reader for the location and pass it on |
| `body_reader_2k`, `body_reader_64k` | `/v1/read`, `agent_body_usage.rb` | keeps the JSON answer of the mock, 229 or 231 bytes with its `Content-Length`, and at its last byte runs Ruby once: `Nginx::Filter::Body#json` reads the usage, and two variables are set through `Nginx::Var` |

The two sizes differ in the request body, which the reader does not read;
the answer is a short message at both. All four scenarios are in the
default set.

First measurement, 2026-12-10: the base `next` at `f67c27f39` and the head
of the PR that added the scenarios
([#981](https://github.com/matsumotory/ngx_mruby/pull/981), the same
binary), nginx 1.31.10, Ubuntu 22.04 (gcc 11, valgrind 3.18.1), container on
aarch64, `PERF_N=20000`. The two builds differed by at most 2 Ir per request
in these rows; the table has the numbers of the head. Ir per request
without the GC (with it in brackets), and the calls of `ngx_mrb_start_fiber`
per request:

| Request | `proxy_plain_*` | `body_plain_*` | `body_reader_*` | `ruby_calls` of `body_reader_*` |
|---|---|---|---|---|
| 2 KB | 21666 | 21230 | 41655 (47147) | 1.00 |
| 64 KB | 21974 | 21557 | 42161 (47654) | 1.00 |

- The reader, `body_reader_*` minus `body_plain_*`: 20,425 Ir at 2 KB and
  20,604 at 64 KB without the GC (25,917 and 26,097 with it), 1.7 times the
  11,856 Ir of `hello` that the plan uses as H. It runs Ruby once per
  request at both sizes.
- Where the 25,921 Ir of `body_reader_2k` minus `body_plain_2k` go, from
  the self cost in the two profiles of another build and run of the head
  (47,151 and 21,230 Ir per request), by the source file of the code:
  7,645 in mruby outside `gc.c` (the VM, the method lookups of
  `Nginx::Filter::Body.new`, `#json` and `Nginx::Var`, the Hash and the
  Strings); 5,950 in ngx_mruby's JSON reader
  (`src/http/ngx_http_mruby_json.c`), which checks the 229 bytes of the
  answer at the first call of `#json` and makes the Hash of the usage;
  5,794 in mruby's `gc.c`; 3,909 in the C library (`malloc` and `free`,
  `memcpy`, `memset`, and the string functions of its headers that gcc
  inlines); 1,437 in nginx; 495 in `src/http/ngx_http_mruby_var.c`, the two
  variables of `Nginx::Var`; 440 in the rest of ngx_mruby's C (the run of
  the code in a fiber, the request's context); and 252 in the reader's own
  C, which keeps the body in a buffer of its own and frees it after the
  Ruby code ran.
- In a location without a reader, the reader's filters run 46 Ir per
  request: 20 in the header filter, and 13 in each of the two calls of the
  body filter, one with the bytes of the response and one with its last
  buffer. Each finds no reader in the location's configuration and calls
  the next filter. `callgrind_annotate` lists the instructions of one of
  the two calls under the name `ngx_output_chain` in
  `ngx_http_mruby_body_reader.c`. The same template without the directive,
  in which nginx installs neither filter, measured 21,467 and 21,822 Ir per
  request on the same build, 237 and 265 more than `body_plain_*`. In the
  profiles of the other run at 2 KB, the difference, 236 Ir, is in two
  source files: the 46 Ir of `ngx_http_mruby_body_reader.c` with the
  directive, and 282 Ir more in `malloc.c` of the C library without it.
  With the directive, nginx reads more configuration at startup and
  ngx_mruby compiles the reader's script, which leaves the heap in another
  state, and the instructions of `malloc` depend on that state: in the
  shared dictionary scenarios, one more handler in a location that they do
  not request moved their numbers on the same binary as well.

### Reference agent proxy scenario in the comparison

`reference_stream_50` measures the reference agent proxy of
`examples/agent-proxy/` end to end, as section 8 of the plan asks: the
access handler that checks the key, reads `model` with `body_json`, checks
the budget in the shared dictionary and routes; the relay of the stream;
the event filter that reads the usage of `message_start` and
`message_delta`; and the log handler that charges it with two `incr`.
`test/soak/nginx.reference.conf` holds the `http {}` block of the example's
`nginx.conf` in the place of `__SOAK_EXAMPLE_HTTP__`, with the changes that
`reference_http` in `test/soak/scenarios.rb` lists: the paths of
`proxy.rb` and `tables.rb`, `listen` on the port of the scenario, the
locations `/status` and `/debug/stats` of the other templates, `access_log
off`, and the mock on the scenario's mock port as provider a. The request
is the 2 KB Messages body of `proxy_stream_plain_50` with
`"model": "mock-claude-large"` and `x-api-key: local-key-team`, and the
answer the same stream of 50 deltas.

Measurement of 2026-12-06: the PR that added the scenario
([#933](https://github.com/matsumotory/ngx_mruby/pull/933)), nginx 1.31.8,
Ubuntu 22.04 (gcc 11, valgrind 3.18.1), container on aarch64,
`PERF_N=20000`: 249,813 Ir per request, 217,237 without the GC and 216,812
without the GC and the two constant lookups that miss the cache, with 5.00
Ruby runs per request. That is 162,747 Ir above `proxy_stream_plain_50`
(54,065), of which 91,678 is the event filter of `event_filter_50` and
71,069 the access and log handlers and the longer `events=` list. The
design of the example ([agent-proxy-example.md](../proposals/archive/agent-proxy-example.md),
section 8) has the details.

### Thresholds and calibration

A scenario is `WARN` when its judged number (the column `judged`: without GC
and constant lookups, or without GC where the misses may come from a clear
of the constant cache in the head; "What it measures") is 3% or more above
the base (`PERF_WARN_PERCENT`), and `FAIL` from 5% (`PERF_FAIL_PERCENT`).
The exit status is 1 when a scenario is `FAIL`, when a measurement fails
(`ERROR`: an unexpected response, a line at the `error` level or above in
`error.log`, a timeout, a missing dump, or a window that does not hold the
requests, see "In CI"), or when no scenario was compared. There are two
exceptions, for a scenario that needs a feature of the head: a base that
answers with an unexpected response while the head passes, and a base that
does not know an ngx_mruby directive. The scenario is shown
as `n/a` and does not fail the run. The first holds only when nothing else went
wrong in the base measurement. Its `error.log` may have the lines that
ngx_mruby logs when the Ruby code of a request raises (`mrb_run failed:
return 500 HTTP status code to client: error: ...`), which is what a base
that lacks a Ruby method or class of the head logs (`NoMethodError`,
`NameError`). Any other line at the `error` level or above makes the
scenario `ERROR`, for example the `connect()` or `recv()` error that nginx
logs when the mock LLM failed and nginx answered 502. So do a problem of
the mock, and more than five lines at those levels in one log: the report
shows five lines per log and does not read the rest. The second is a base
that stops at startup with `unknown directive "mruby_..."`, or with
`invalid parameter "change"` for a base whose event filter does not know the
parameter, when that is its only problem. It does not hold for the templates with which every base starts
(`nginx.conf`, `nginx.agent.conf` and `nginx.stream.conf`, `BASE_TEMPLATES` in
`test/perf/perf.rb`): a new directive in one of them would turn all of its
scenarios to `n/a`, so it stays `ERROR`, and a scenario with a new directive
gets a template of its own. A start that fails for another reason is `ERROR`.

The thresholds were checked with a null change on 2026-10-03: three runs of
`compare.sh` on two checkouts with the same build inputs (`next` at
`f713d4e`, and a branch that changes only `test/` and the documentation),
with nginx 1.31.6 on Ubuntu 22.04 (gcc 11, valgrind 3.18.1) in a container
on aarch64. The first run built both trees; the other two measured the same
builds again (`ONLY_RUN=1`). Change of head against base, total / without
GC:

| Scenario | Base Ir/req (w/o GC) | Run 1 | Run 2 | Run 3 |
|---|---|---|---|---|
| `hello` | 11736 (11039) | +0.002% / +0.003% | -0.000% / -0.000% | +0.008% / +0.008% |
| `headers` | 36002 (34025) | +0.002% / +0.002% | -0.002% / -0.002% | +0.000% / +0.000% |
| `var` | 21199 (19700) | -0.000% / -0.000% | +0.000% / +0.000% | +0.000% / +0.000% |
| `filter` | 14010 (13089) | -0.002% / -0.002% | -0.002% / -0.002% | +0.002% / +0.002% |
| `sleep` | 15427 (14654) | -0.006% / -0.007% | -0.002% / -0.002% | +0.000% / +0.000% |
| `sub_request` | 48710 (47538) | -0.003% / -0.004% | -0.001% / -0.001% | -0.001% / -0.001% |
| `file` | 14009 (13075) | +0.002% / +0.002% | +0.000% / +0.000% | -0.002% / -0.002% |

The largest change is 0.008%, about 1 instruction per request, more than
300 times below the 3% of `WARN`; `N` does not need to be raised. A later
run on 2026-10-04, on new builds of the same two checkouts, measured
`sub_request` at +0.076%
(47501 and 47537 Ir per request without GC) and every other scenario
within 0.011%: `sub_request`, which proxies to a second server, varies the
most, on the CI runner as well (below). A request
to `/status` that wakes `callgrind_control` costs about 12500 instructions
(the connection included), and parts of two of them are in each window, at
most about 0.01% of the smallest window (`hello`, 235 million
instructions).

The agent proxy scenarios were checked with null changes on 2026-10-04:
two in the same kind of container on aarch64, with all nine of them (the
two left out of the default set included), and the `perf` job of the pull
request that added them on the CI runner (x86_64, run 37152930938: base
`next` at `f62880c`, head the merge commit, no build input changed), with
the seven of the default set. Change of head against base, total / without
GC:

| Scenario | aarch64, same build twice (`next` at `4f29b06`) | aarch64, `compare.sh`, `next` at `f62880c` and the pull request | x86_64, CI run 37152930938 |
|---|---|---|---|
| `proxy_plain_2k` | +0.000% / +0.000% | +0.005% / +0.005% | +0.000% / +0.000% |
| `proxy_plain_64k` | +0.005% / +0.005% | +0.009% / +0.009% | -0.110% / -0.110% |
| `proxy_stream_plain_50` | +0.042% / +0.042% | +0.023% / +0.023% | -0.063% / -0.063% |
| `proxy_stream_plain_1000` | +0.004% / +0.004% | +0.007% / +0.007% | not run |
| `auth` | +0.000% / +0.000% | +0.000% / +0.000% | +0.000% / +0.000% |
| `route_json_2k` | +0.000% / +0.000% | +0.000% / +0.000% | -0.000% / -0.000% |
| `route_json_64k` | +0.000% / +0.000% | +0.000% / +0.000% | not run |
| `ruby_call_1` | +0.000% / +0.000% | +0.000% / +0.000% | +0.000% / +0.000% |
| `ruby_call_10` | +0.003% / +0.004% | +0.000% / +0.000% | +0.000% / +0.000% |

The scenarios with an upstream vary the most, and the `non_buffered_calls`
do not explain all of it. On aarch64, `proxy_stream_plain_50` moved by up
to 0.042% with its calls at 5.01 and 5.02 per request in base and head. On
the CI runner, `proxy_plain_64k` moved by -0.110% (22530 and 22506 Ir per
request) with its calls at 1.00 in both builds, and `proxy_stream_plain_50`
by -0.063% while its calls went from 4.86 to 4.94, which alone would add
about 0.14%. A second run of that job (37156005549, on the commit that
applied the review of that pull request, again with no build input
changed) measured `proxy_plain_64k` at +0.30% (22564 and 22630 Ir per
request, calls 1.00 in both builds) and `proxy_stream_plain_50` at +0.39%
while its calls went from 4.92 to 5.17, which the comparison estimated at
+0.43%; every other scenario stayed within 0.02%. Other work whose amount
depends on timing, such as how many reads the 64 KB request body takes, is
not counted. Between runs of the same build on aarch64, `auth` measured
46797 and 46977 Ir per request without GC (0.38%) and `route_json_2k`
106066 and 106246 (0.17%). The largest change between the base and the
head of one run, which the thresholds compare, is 0.39% in these runs,
about 8 times below the 3% of `WARN`. Later runs on the runner can move the
scenarios with an upstream by a few tenths of a percent as well; a change
of these scenarios near `WARN` needs a second run, and the
`non_buffered_calls` note, before it is taken as a regression.

In the `compare.sh` run, the seven scenarios of `test/soak/nginx.conf`
failed their window check in both builds on aarch64: they counted
`ngx_mrb_run` then, and callgrind recorded two calls of it per request (see
"Agent proxy scenarios in the comparison"). They count
`ngx_mrb_start_fiber` now. A null change on 2026-10-04 in the same kind of
container (`compare.sh` with `next` at `45c9e52` as the base and a branch
that changes only `test/perf/` and the documentation as the head) found
exactly 20000 calls of it in each window of the seven, in both builds, and
measured every scenario of the default set within 0.017%
(`proxy_stream_plain_50`), the seven within 0.009%.

To check that the thresholds fire, the head was a copy of the base with an
empty loop of 100 iterations (`volatile` counter) at the start of
`ngx_mrb_run`, which each of the seven scenarios of that time runs once per
request (the agent proxy scenarios came later; the `proxy_*` ones run no
Ruby, and `ruby_call_10` runs it ten times). The self cost of
`ngx_mrb_run` grew by 604 instructions per request in every scenario, and
the report showed `hello` +5.47% (`FAIL`), `filter` and `file` +4.62%,
`sleep` +4.10%, `var` +3.07% (`WARN`), `headers` +1.79% and `sub_request`
+1.26% (`ok`), the 604 instructions over the Ir per request without GC of
each scenario, and `compare.sh` exited with 1. In instructions, 3% is
about 330 per request in `hello` and 1430 in `sub_request`.

On the CI runner (ubuntu-22.04, x86_64, the same versions), the `perf` job
of the pull request that added it is the same null change: the base was
`next` at `f713d4e`, the head the merge commit. Four runs of that job, each
building both trees: runs 1 to 3 on the first commit of that pull request
(the run and two re-runs of the job), run 4 on its second commit, which
changed only the documentation:

| Scenario | Base Ir/req (w/o GC) | Run 1 | Run 2 | Run 3 | Run 4 |
|---|---|---|---|---|---|
| `hello` | 11669 (11006) | -0.003% / -0.004% | -0.003% / -0.003% | +0.000% / +0.000% | +0.000% / +0.000% |
| `headers` | 39424 (37267) | -0.002% / -0.002% | +0.000% / +0.000% | +0.000% / +0.000% | +0.000% / +0.000% |
| `var` | 22383 (20706) | +0.000% / +0.000% | +0.000% / +0.000% | +0.000% / +0.000% | +0.000% / +0.000% |
| `filter` | 14569 (13636) | +0.000% / +0.001% | +0.003% / +0.004% | +0.000% / +0.000% | +0.003% / +0.002% |
| `sleep` | 15833 (15068) | +0.006% / +0.006% | +0.000% / +0.000% | +0.001% / +0.001% | +0.002% / +0.002% |
| `sub_request` | 49996 (48854) | +0.001% / +0.001% | +0.016% / +0.016% | -0.001% / -0.001% | +0.020% / +0.021% |
| `file` | 14309 (13360) | +0.002% / +0.002% | +0.000% / +0.000% | -0.002% / -0.003% | +0.000% / +0.001% |

Two more runs of the job, on the commits that applied the reviews of that
pull request (still with no change to a build input), gave every scenario
within 0.007% except `sub_request`, at +0.005% and -0.047% (48706 and 48683
Ir per request without GC). Over the six runs up to 2026-10-04:

- Between base and head of one run, the largest change was about 0.05%
  (`sub_request`, about 23 instructions); every other scenario stayed
  within 0.007%.
- Between runs, `sub_request` measured from 48683 to 48857 Ir per request
  without GC (0.36%); every other scenario stayed within 0.015%.

`sub_request`, which proxies to a second server, is the scenario that
varies; even its largest change within a run is about 60 times below the 3%
of `WARN`. Base and head are measured in the same job, one after the other,
so it is the change within a run that the thresholds see. The numbers differ from those of
aarch64 because the instruction set differs; on x86_64, callgrind shows no
recursion suffix on the GC entry points, and the number without GC again
equals the inclusive cost of `mrb_incremental_gc` that `callgrind_annotate`
prints. On `next`, `ci-ok` needs the job; see "In CI" below.

### Known differences

These differences of the bundled mruby are accepted, so a later comparison
measures against them; the base of a pull request is `next` with mruby
4.1 since #678 (4.1.0-rc2, and 4.1.0 since #917, which changes only the
version string and the release date).

- mruby 4.1.0-rc2 against 4.0.0, both with the GC root holder of #682
  ([the comparison on #678](https://github.com/matsumotory/ngx_mruby/pull/678)):
  `auth` 42599 → 45621 Ir per request without GC (+7.10%), and the GC share
  of the scenarios with Ruby grows, for example `auth` 3.7% → 13.5% and
  `headers` 6.6% → 20.9%; the other scenarios stay below `WARN` without GC.
  - The number without GC: the VM and the core of mruby 4.1 run the same
    bytecode with more instructions in `auth` (about +2260 Ir per request
    in mruby's own functions): a two-way method cache that finds 22 methods
    per request by a search where 4.0.0 found 17, `Hash` lookups of String
    keys through `obj_eql`, and another split of the argument parsing of C
    methods. These are how mruby 4.1 is built; none is known as a defect.
  - The GC share: when the heap has no free slot, mruby 4.1 runs a full GC
    instead of adding a heap page if its last mark left room (mruby commit
    c009f1633, "gc: try to reclaim before growing the object heap", made to
    bound the heap of small fixed-arena targets). A worker of ngx_mruby
    keeps about 1100 live objects in two pages of 1024, so the heap runs out
    before an incremental GC starts, and each time a full GC runs.
    `GC.interval_ratio` does not change it, and a larger heap
    (`MRB_HEAP_PAGE_SIZE` 4096, or pages that `mrb_gc_add_region()` adds at
    the start) takes the GC share to 0-3% but raises the number without GC
    in most scenarios, by up to 17%; the measurements are on #678. Since
    #1008, `ngx_mrb_gc_settings()` (`src/http/ngx_http_mruby_gc_roots.h`)
    turns that full GC off: the heap grows when it is full, as up to mruby
    4.0, with no page added in advance. In the comparison of #1008 with
    `next` at `dee9b1675` (linux/arm64), the GC share of `auth` went from
    13.4% to 4.1% and of `headers` from 17.3% to 5.6%, and no scenario
    changed by more than 1.4% without GC. The other GC settings are
    mruby's defaults. In return, a worker keeps a larger heap. A pull request
    takes the setting back if a later measurement shows a cost.
- These differences were accepted on 2026-10-31 (the record is on #678).

A comparison whose base bundles an older mruby than the head measures such
a difference again: one with a commit of `next` from before #678 as the
base meets the differences of mruby 4.0.0 above. The comparison with the
previous tag before a tag (see "Design principles" in `AGENTS.md`) has an
older base as well: before the first pre-release of v3 the base is
`v2.7.2`, which bundles mruby 3.3.0. No line of the file covers mruby 3.3
against 4.1, so the `WARN` and `FAIL` rows of that comparison go to the
owner as the rule says. `test/perf/accepted.txt`
lists the accepted differences, one line each: a condition, the scenario,
and an allowance on the change of the judged number, in percent.
There are two conditions. `mruby-version` compares the `MAJOR.MINOR` of
`MRUBY_RELEASE_MAJOR` and `MRUBY_RELEASE_MINOR` in
`mruby/include/mruby/version.h` of each build's tree; the comment at the
top of the file has the format. `mruby-version 4.0 4.1 auth 8` applies
when the base bundles mruby 4.0.x and the head 4.1.x; such a line applies
only when both builds match it. `pull-request` is described below. When
a line applies, a `WARN` or `FAIL` row of its scenario
within the allowance shows as `ok (accepted: mruby 4.0.0→4.1.0, +8%)`,
does not fail the run, and is a notice in the annotations of the job; a
change above the allowance keeps its `WARN` or `FAIL`. A header line of
`report.txt`, and a line below the table of the job summary, print the
mruby version of both builds and the differences that applied, for
example `perf: mruby: base
4.0.0, head 4.1.0; accepted differences (accepted.txt): auth up to +8%
(mruby 4.0.0→4.1.0)`, or `none apply`. `perf.rb` reads the file before it
measures and stops at a line that is not in the format, with the file and
the line number; `--self-test` checks the file too. The GC share is
printed and not judged, so the file has no allowance on it.

The other condition, `pull-request`, is for a `FAIL` that the owner
accepted on a pull request (see "In CI"). Its line names the base branch
and the number of the pull request, for example `pull-request next 812
stream_sleep 7`, and applies only in the `perf` job of that pull
request, which passes them to `perf.rb` as `PERF_BASE_REF` and
`PERF_PULL_REQUEST`; a local run without them, the comparison with the
previous tag among them, applies no such line. The row shows as `ok
(accepted: pull request #812 to next, +7%)`, and the header line adds
`pull request #812 to next`. When a `pull-request` line and a
`mruby-version` line apply to one scenario, the `pull-request` line
does. The line stays in the file after the merge as the record, and
applies to no other pull request.

On `master`, `test/perf/accepted.txt` has the same format and no line
yet; there, a `pull-request` line names `master` (for example
`pull-request master 812 auth 7`). The mruby 3.3.0 of `master` has no
constant cache: `OP_GETCONST` calls `mrb_vm_const_get` on every lookup
(`mruby/src/vm.c` on `master`), so the cost of a constant lookup does not
depend on where the ireps were allocated. `master` therefore judges the
number without GC, with the lookups counted, and its report prints no
`const_misses` or `const_clears`.

### Running it

When the pull request changes an input of the measured binary or the
measurement (`perf` `true`), its author runs the comparison with the base
before marking it ready and quotes the report ("Design principles" in
[AGENTS.md](../../AGENTS.md)); the `perf` job ([In CI](#in-ci)) then runs
it again on the runner.

The driver needs CRuby 3.0 or later and valgrind with `callgrind_control`
and its helper `vgdb`, which work on Linux; `perf.rb` stops at once
without them. On macOS, run it in a Linux container. To compare this
checkout with `origin/next` in a container, in one command:

```console
$ rm -rf build_perf/base-src && git archive --prefix=build_perf/base-src/ origin/next | tar -x && docker run --rm -v "$PWD":/work -w /work ubuntu:22.04 sh -c 'apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y build-essential rake ruby bison git gperf wget ca-certificates zlib1g-dev libpcre3-dev libssl-dev valgrind >/dev/null && sh test/perf/compare.sh build_perf/base-src'
```

On Linux:

```console
$ sh test/perf/compare.sh build_perf/base-src          # build both, then compare
$ ONLY_RUN=1 sh test/perf/compare.sh build_perf/base-src
$ ONLY_RUN=1 PERF_SCENARIOS=hello,var sh test/perf/compare.sh build_perf/base-src
$ sh test/perf/run.sh                                  # measure this checkout only
```

`compare.sh BASE_DIR [HEAD_DIR]` builds `BASE_DIR` into `build_perf/base` and
`HEAD_DIR` (default: this checkout) into `build_perf/head`, each with the
third-party gems at the commits of the `build_config.rb.lock` committed in
it. The gems therefore differ only where the head changes the lock, and a
pull request that moves a gem to another commit is measured with that
commit, as it would be merged. A checkout that has no lock (one from before
the lock was committed) takes the lock of the other side: the base the
head's, the head the one that the base build wrote. The report says how many
gems are at different commits and lists them. The measurement (`test/perf/`, the scenarios in `test/soak/`) comes
from this checkout for both builds. The first run builds two trees (a few
minutes each); the measurement of the default HTTP scenarios takes about 140
seconds per build (139 seconds on the CI runner, 28 of them in `sleep`), and
`proxy_stream_plain_1000` and `route_json_64k` add about 80 and 130 seconds
when `PERF_SCENARIOS` names them.

The report goes to `build_perf/report.txt` and
`build_perf/report.json`. `test.sh` starts its mock LLM upstream on 12372
too, so do not run it at the same time.

| Variable | Default | Meaning |
|---|---|---|
| `ONLY_RUN` | unset | set to skip the builds |
| `NUM_THREADS_ENV` | half of the CPUs | build parallelism (passed to `build.sh`) |
| `PERF_SCENARIOS` | `DEFAULT_SCENARIOS` of `test/perf/perf.rb` | comma-separated scenario names |
| `PERF_N` | 20000 | requests or TCP sessions in the measured window (the `jwt_*`, `http_signature` and `event_change_*` scenarios: a tenth of it) |
| `PERF_WARMUP` | 2000 | requests or TCP sessions before the window (the `jwt_*`, `http_signature` and `event_change_*` scenarios: a tenth of it) |
| `PERF_WARN_PERCENT` | 3 | WARN from this change of the judged number (the column `judged`) |
| `PERF_FAIL_PERCENT` | 5 | FAIL from this change |
| `PERF_PORT_BASE` | 12370 | HTTP port; the next is the HTTP backend or TCP data port, the third is the mock LLM or unused stream GC control port |
| `PERF_REPORT_DIR` | `build_perf` | where `report.txt` and `report.json` go |
| `PERF_ACCEPTED_FILE` | `test/perf/accepted.txt` | the accepted differences (see "Known differences"); an empty file shows the verdicts without them |
| `PERF_BASE_REF` | unset | the base branch of the pull request, matched against the `pull-request` lines of the accepted file; set with `PERF_PULL_REQUEST` or not at all |
| `PERF_PULL_REQUEST` | unset | the number of the pull request; the `perf` job sets both variables |
| `PERF_REQUEST_FUNCTIONS` | `ngx_mrb_start_fiber` | names of the function counted once per request in the scenarios of `test/soak/nginx.conf` (see "In CI") |

### In CI

The `perf` job repeats on the runner the comparison that the author ran
locally before marking the pull request ready ([Running
it](#running-it-1)), so that the result does not rest on one machine
alone. The `perf` job of `.github/workflows/test.yml` starts on ready pull
requests whose run builds (`build` is `standard` or `full` in [Which jobs a run
starts](#which-jobs-a-run-starts)), and compares when `test/ci/changes.sh`
gives `perf` `true`, that is when the pull request changes an input of the
measured binary or the measurement, or when it has the label `perf` (read
when the job runs, so adding the label and re-running the job is enough). A
pull request that changes only `test.yml` among these files compares only
with the label, and a pull request whose files are all outside the code and
the tests skips the job, with the label too. The inputs of the binary are what
`test/build_release.sh` copies: `src/`, `mrbgems/`, `mruby/`, `dependence/`
(ngx_devel_kit, which `Makefile.in` adds to nginx), the top-level build
files `build_config.rb`, `configure`, `config.in`, `Makefile.in`,
`build.sh` and `nginx_version`, and the gem lock `build_config.rb.lock`. The
measurement is `test/perf/`,
`test/build_release.sh`, the scenario files in `test/soak/` (the
templates `nginx.conf` and `nginx.*.conf`, `scenarios.rb`,
`http_client.rb`, `tcp_client.rb`, `mock_llm.rb`, `handlers/`), and the
files outside of it that the scenarios use (`nginx.conf`, `proxy.rb` and
`tables.rb` of `examples/agent-proxy/`, and
`test/t/cases/_signature_tokens.rb` and `_http_signatures.rb`). The job of `master` is the same, with two
differences: `master` commits no gem lock, so the lock is not an input
there, and `master` has no soak job, so its `perf` job runs the check of
the mock LLM (`ruby test/soak/mock_llm_test.rb`), which `test/soak/run.sh`
runs on `next`, before it compares. On `next`, a change of
`test/soak/mock_llm_test.rb` gives `soak` `true` and so runs that check in
the `soak` job; on `master`, where `soak` starts no job, such a change
alone runs it only when the pull request has the label `perf`.

A change of `nginx_version` builds the head with another nginx, so its
`WARN` or `FAIL` measures nginx's own cost as well as ngx_mruby's; read the
functions of the profiles (below) before taking it as a regression of
ngx_mruby.

The checkout of a pull request is the merge commit (`refs/pull/N/merge`);
the job compares its first parent, the base branch, with the merge commit,
so the difference is the change of the pull request as it would be merged.
The table is in the job summary, with the reasons of the failed
measurements below it; `WARN`, `FAIL`, `ERROR` and `n/a` rows and a run
that compared no scenario are annotations; the job fails on `FAIL` and
`ERROR`. A measurement fails (`ERROR`) when nginx does not start or answer,
`callgrind_control` fails or times out, the dump is missing, `error.log` has
a line at the `error` level or above, or the window does not hold the
requests: 0 Ir, or not the expected calls of the scenario's request
function: exactly one call of `ngx_mrb_start_fiber` per request in the
scenarios of `test/soak/nginx.conf`, and in the agent proxy scenarios
the functions and counts of the table in "Agent proxy scenarios in the
comparison" (`callgrind_control` prints "OK." even when vgdb did not reach
the process, so an empty window is caught here). Only a base that answers a
scenario with an unexpected response and has no other problem than
ngx_mruby's `mrb_run failed` lines, or that does not start because it does
not know an ngx_mruby directive of a template of its own (a scenario that
needs a feature of the head; see [Thresholds and calibration](#thresholds-and-calibration-1) of
the performance comparison) gives `n/a`, and a run in which no scenario was
compared fails.

The calls of the request function are counted by name. A copy that GCC
makes of a function at `-O2` (`ngx_mrb_start_fiber.part.0`, `.isra.0`,
`.constprop.0`, `.cold`) counts as the function, and a call from one copy to
another counts once, so a change that makes GCC split or clone it does not
fail the window. A pull request that renames `ngx_mrb_start_fiber`, or
moves the start of the fiber of a Ruby run to another function, has to add
the new name to `REQUEST_FUNCTIONS` in `test/perf/perf.rb` and keep the old
one: the `perf.rb` of the head measures the base too, and a call between
two listed names counts once. GCC cannot inline `ngx_mrb_start_fiber` now,
because it is defined in `ngx_http_mruby_async.c` and called from
`ngx_http_mruby_module.c`. A change that lets the compiler inline it (for
example making it `static` in the file of its single caller, or a build
with LTO) would leave no call of it in the profile, and every window of the
scenarios of `test/soak/nginx.conf` would hold 0 calls, so such a change has to list a function
that keeps a real call.
`PERF_REQUEST_FUNCTIONS` (comma-separated) overrides the list for a local
run, `REQUEST_FUNCTION_CALLS` sets another number of calls per request
for a scenario, and `SCENARIO_REQUEST_FUNCTIONS` another function. `ruby test/perf/perf.rb --self-test` checks the name rules
and the reading of a profile on a made-up profile, without a build or
valgrind; `compare.sh` and `run.sh` run it first.

`ci-ok` needs the job on `master` and on `next`, so a `FAIL` or an
`ERROR` row fails the required check, and a `WARN` row does not.
Instruction counts do not vary with the runner's speed (calibration
above). In the 15 runs of the job that
compared on the pull requests to `next` from #779 to #791 (2026-11-09 and
10, 16 scenarios each), every row was `ok`, the largest change 0.60%
without GC (`responses_stream_plain_50`). Judged again without the
constant lookups as well (the profiles of the runs of #788, #791 and #794),
every row stays `ok`. On `master`, the latest runs of the job on the pull
requests to `master` merged from 2026-10-19 to 2026-11-24 compared in 28
runs (14 scenarios each; 23 of the pull requests changed `src/`,
`mrbgems/`, `mruby/` or `build_config.rb`), and every row was `ok`; the
largest change in either direction was -0.62% without GC
(`proxy_stream_plain_50` on #822, 57543 to 57186 Ir per request).
"Design principles" in
[AGENTS.md](../../AGENTS.md) says what each verdict asks of the pull
request: a `WARN` goes to the owner through the review, and a `FAIL`
holds the merge until the owner accepts it on the pull request. An
`ERROR` is a measurement that failed: fix the run or run it again.

To pass a `FAIL` that the owner accepted, the pull request adds a line to
`test/perf/accepted.txt` after the owner's acceptance is in a comment on
it (the comment names the run, the scenario and its change): the
condition `pull-request`, the base branch, the number of the pull
request, the scenario, and an allowance in percent at or above the
measured change of the judged number, for example `pull-request next 812
stream_sleep 7` for +6.05% ("Known differences"). The push of the line
runs the job again, which shows the row as `ok (accepted: ...)` and
passes; a later change above the allowance is a `FAIL` again. A `FAIL`
that no line covers, or an `ERROR`, keeps `ci-ok` failed.

On #766, two runs of the job measured `stream_sleep` at +6.05% (`FAIL`)
and a third run on the same base and head commits at -0.01%; the
difference was the misses of mruby's constant cache, which the judged
number now leaves out ("What it measures"). Judged again from the
profiles of those runs, both give `ok` (+0.19% and -0.01%), and the first
has the note on `const_misses`.

The artifact `perf-callgrind` has the report, and for `base` and `head` the
profiles of the windows (`callgrind/callgrind.out.<scenario>`), the output
of `callgrind_control` and valgrind, and the nginx logs. To see where a
change comes from, print the functions of the same scenario in both builds
and compare them:

```console
$ callgrind_annotate --inclusive=yes build_perf/head/callgrind/callgrind.out.var | head -40
$ callgrind_annotate build_perf/base/callgrind/callgrind.out.var > base.txt
$ callgrind_annotate build_perf/head/callgrind/callgrind.out.var > head.txt
$ diff base.txt head.txt
```

The counts are for the whole window; divide by `PERF_N` for one request.
KCachegrind and QCachegrind open the profiles as well.

## Site CI

The Markdown link check recognizes heading anchors and explicit anchors
written as `<a id="name"></a>`. Use an explicit anchor to preserve an old
link when renaming a heading. Code examples do not define anchors. Run
`python3 site/scripts/test_check_links.py` from the repository root to
check this compatibility behavior; `npm run check:ci` also runs it.

`.github/workflows/site.yml` runs on every push to `next` and on
`workflow_dispatch` (`site-dispatch.yml` of `master` starts it after every
push to `master`), not on pull requests. Local site checks cover the PR
head before it is ready; deployment validates the merged tree.

| Job | What it does |
|---|---|
| `build` | Builds a fresh clone (`check-fresh-clone.sh`), builds it again with network access blocked (`check-offline-build.sh`), builds the v2 pages from `master` (`build-v2.mjs`), and runs `npm test`, `check_links.py`, the checks of `npm run check`, `contrast.py`, the Ruby blocks with the `mrbc` of the bundled mruby and `check-v2.mjs --no-browser`. It uploads the built site as the artifact `site`, and as `github-pages` only when every step passed |
| `deploy` | Publishes the artifact `github-pages` to GitHub Pages, on `next` only, after `build` passed |
| `verify-live` | Reads the deployment back: the artifact's commit and the deployed commit, the branch policy of the environment, the published bytes of the pages that the screenshots below compare (`check-live.mjs` fetches each page that is not the artifact's bytes again every 30 seconds, until every page is or 600 seconds have passed since the first attempt, and fails then: right after a deploy, the CDN in front of GitHub Pages can still answer with its copy of the earlier build, which `cache-control: max-age=600` lets it keep for 10 minutes; neither the request's `cache-control: no-cache` nor a query string reaches the new build, and each page has its own cache entry, so `/` can be the new build while `/ja/` is still the earlier one; after a release, the rebuild of the same commit differs from that copy only in the release that the pages name. The screenshots then read the same pages, from the list of `site/scripts/lib/live-pages.mjs` that both scripts read, and wait again when the browser still gets a page that differs from the artifact (below); `site/scripts/test-check-live.mjs`, which `npm test` runs, checks the wait against a local server), the redirect to HTTPS, the kept verification file, Lighthouse on the live home page, and screenshots of the published pages in the two patterns (below) |

The screenshots come from `site/scripts/screenshots-live.mjs`. It opens
the published pages in one read-only browser context for each engine and
language, and fails on a response of 400 or more, a page exception, a
failed or blocked request, or HTML that differs from the artifact. Right
after a deploy, GitHub Pages answers some files with 503 for a short time.
From 2026-10-29 to 2026-11-16, 8 of the 14 runs of `site.yml` on `next`
that failed or passed only on a re-run failed on that alone, 1.5 to 2
minutes after the deploy; the other 6 failed in the build, the deploy,
the setup of the verification job or its check of the deployment through
the GitHub API. The re-runs of 3 of the 8 started the check 126, 144
and 289 seconds after the failure and got 200, so the 503 ended within 153
seconds in the quickest case. When the only errors of a context are 5xx
answers of the site's own origin and failed requests of the same URLs, the
script fetches each of those URLs with Node every 5 seconds until it
answers 200, then checks that context again from its first page, once.
The browser can also get a page that differs from the artifact after
`check-live.mjs` has seen every page as the build: the CDN can answer a
navigation with its copy of the earlier build after a fetch from Node got
the new one. Until 2026-12-24 the pages differed between builds of different
days, because the header showed the date on which the build read the star
count of the repository. In run
49102662142 of `site.yml` (2026-12-13), `check-live.mjs` saw all 10 pages
as the build at its first attempt, and this step then failed because the
`/` that Chromium got differed from the artifact; the same job passed
when it ran again. The run does not show which of two causes it was. The
site answers with `vary: Accept-Encoding`, which lets the CDN keep a copy
for each value of that header, and two requests sent one after the other
can reach different cache nodes (their `x-served-by` differs), which can
hold different copies for the same headers. When the only error of a
context is such HTML (with the 5xx answers above or without them), the
script opens the pages of the context every 5 seconds in a new read-only
context of the same engine, loading the documents only, until each of
them answers the artifact's bytes, then checks the context again, once.
The wait reads the pages through the same path as the visit (the
`route.fetch` of the read-only context, with the request headers of the
engine's navigation), not with Node, so that with either cause it reads
what a visit gets; the second visit compares the bytes again, so a wait
that read another copy than the visit fails the step, and never passes
it. The waits of a run share a limit of 240
seconds; the job's `timeout-minutes: 25` covers them with the steps
before (the comment of the job in `site.yml`). A URL that does not answer
200, or a page that is not the artifact, within the limit, a second
failure of the same context, and every other error fail the step at once,
as before. The script prints each retry (the context, the URL, its status
or the HTML that differed, the seconds and the number of fetches or polls
of the wait, and the errors of the first attempt), and its
`evidence.json` lists them under `retries`, with `kind` `status` or
`html`. `--local` never retries.
`site/scripts/test-screenshots-live.mjs`, which `npm run check:ci` runs,
puts a proxy in front of the built site and checks four cases of status:
a 503 that ends is checked again and passes, a 503 that stays fails at
the limit, and a 404, alone or with a 503 in the same context, fails at
once. It then checks two cases of HTML in each engine, Chromium and
WebKit: HTML that differs from the artifact for the first three
navigations of the engine to `/` is waited for in the browser and the
context passes when checked again, and HTML that keeps differing fails at
the limit. The proxy gives the other HTML only to requests that ask for
`text/html` and carry the User-Agent of the engine, as a navigation of
the engine does and a fetch from Node does not. So a navigation and a
fetch from Node get different pages, as in run 49102662142, and a wait
that read the page with Node fails the case where the first three
navigations get other HTML.

No job runs a browser on the built site before the deploy. Every browser
check runs locally instead, in `npm run check:ci` in `site/`
(`site/scripts/check-ci.sh`), which the author of a pull request that
changes `docs/`, `site/` or `examples/` runs before marking it ready, and
quotes under "How was this tested". For a change of what the home pages alone
use, `npm run check:home` takes its place: the checks of 1 below, and of the
browser checks those of the home pages. The script has the list of these files,
and stops at any other one. Such a change may be merged before this run ("The
site" in `AGENTS.md`). `npm run check:ci` runs:

1. the checks of the `build` job: `npm run build`, the v2
   pages (from `NGX_MRUBY_V2_TREE`, or from a clone of `origin/master` in
   `site/generated/v2-tree`), `npm test`, `check_links.py` on the
   Markdown files that git tracks, `npm run check`, `contrast.py`,
   `check-design-md.mjs` (the values of `site/DESIGN.md` against
   `tokens.css`; not a step of `site.yml`), the
   Ruby blocks with `mrbc` (from `MRBC` or `mruby/build/host/bin/mrbc`;
   without one it says that it skipped the check) and `check-v2.mjs
   --no-browser`;
2. every browser check on every page, which `npm run check:browser` runs
   alone on an earlier build: `check-styles.mjs` and
   `check-japanese-lines.mjs` with `--ja-face noto` in Chromium and
   WebKit, `check-japanese-lines.mjs` on `/v2/ja/`, `check-copy-idle.mjs`
   (the copy buttons of the code blocks, on the start page),
   `check-home-interaction.mjs` (the first screen of the home page from its first paint and the
   light after the load, its parts below each other, its asks, their cards
   and its links), `check-home-film.mjs` (its pictures as they go on with the
   scroll position, in Chromium with a graphics processor; without one it
   checks nothing, and the script lists it as skipped), `check-cta-edges.mjs`
   (the white button of the home page is flat: its edge in the color of its
   face, no gradient or shadow, at rest, hover, keyboard focus and active, in
   both languages and themes), `check-code-layout.mjs` on the v3 and
   v2 pages (no horizontal scroll of code, a continued line of wrapped code
   starts right of the text of its own line (at the text size of the
   patterns also when the indent is capped), no visual line of spaces only
   in the middle of a wrapped line, and the same code block has the same
   height on the English and the Japanese page; it prints the wrapped
   lines that it counts apart: those whose first visual line is only
   indentation, those at the cap of the indent and those inside a JSON
   token, and the narrowest room that a continued line leaves for its
   text), `check-focus.mjs`, `check-page-actions.mjs --browser` (the
   buttons under the title of every page of both versions copy exactly
   their request and the page's Markdown), `check-language-links.mjs`,
   `check-lighthouse.mjs`, `check-project-badges.mjs --browser`,
   `check-search-identifiers.mjs`, `check-v2.mjs` with the search in
   Chromium, `test-read-only-browser.mjs`, `screenshots.mjs`,
   `screenshots-live.mjs --local` and `test-screenshots-live.mjs`.

`check-v2.mjs` also checks the order of the guides in the sidebar: in
each of `/`, `/ja/`, `/v2/` and `/v2/ja/`, the guides follow the order of
the first links to them in the text of the documentation index of that
version and language (`/docs/`, `/ja/docs/`, `/v2/`, `/v2/ja/`), the guides
that the index does not link after them, and the English and the Japanese
sidebar of a version list them in the same order. With the browser, it
opens the same 16 pages as for the scroll of the sidebar in WebKit at
402 by 664 px, opens the menu, and asks the row of the current page to be
inside the visible part of the menu and of the screen.

`check-v2.mjs` also checks the release notes of the built site. A v3 page
of release notes (`/releases/vX.Y.Z/` and `/ja/releases/vX.Y.Z/`) carries
the banner that the version is not released yet
(`data-banner="unreleased"`) when the git tags do not have the version,
with the exact sentence in its language, the link to the GitHub release of
the newest stable release (its notes may not be on `next` yet) and, when
the version has a pre-release, to that of the newest one; no other page of
v3 or v2 carries it. The
sidebar of every page of both versions lists the release notes from the
newest version to the oldest, after the other pages of the group, and the
previous and next links of each page of release notes lead to its
neighbors there. `--repo` names the repository whose tags it reads. In
Chromium at 1440 by 900 px it also opens the newest and the oldest release
notes and two pages near the top of the sidebar, of both versions and
languages: the row of the current page is in the visible part of the
sidebar, and the sidebar is not scrolled when the row is visible without
it. `test-release-state.mjs` and `test-own-shell.mjs`, which `npm test`
runs, check the rules of the banner and of the order on fixtures. The
build stops when release notes have no tag but a newer stable release of
the same X.Y has one: the tags are incomplete (`git fetch --tags`). The
banner comes from the tags at build time, so a tag that is created after a
build leaves the published page as it was until the next run of `site.yml`
("The GitHub release" in
[docs/releases/README.md](../releases/README.md#the-github-release)).

The fresh-clone and offline builds stay in the `build` job; a pull request
that changes `site/package.json`, `site/package-lock.json` or the build
scripts runs them locally as well (`sh scripts/check-fresh-clone.sh`,
`npm run check:offline`). `node scripts/test-site-workflow.mjs`, which
`npm test` runs, fails when `site.yml` gains a pull request trigger or a
job other than these three, or when a check of the `build` job or a
browser check is missing from `check-ci.sh`. `SITE_CI_PAGES` (a JSON array
of routes) limits `check-styles.mjs`, `check-focus.mjs` and
`check-code-layout.mjs` to some pages, and `SITE_CI_VERSION` (`2` or `3`)
`check-code-layout.mjs` to one version, for a quicker local loop; such a
run is not the evidence of a pull request.

A change of `code` or `tests` in the base can break a check of the site
that reads `src/`, `test/` or `build_config.rb` (the directive tables, the
cases, the gems) after the pull request's local run. The run of `site.yml`
on the push of the merge catches it before it deploys, and the fix is a
pull request of its own (condition 2 of "Review and merge" in
[AGENTS.md](../../AGENTS.md)).

A pull request that merges `master` into `next` changes `docs/` as well,
so its author runs `npm run check:ci` in `site/` of its head before
marking it ready. The check of "The 2.x pages of the site" in
`docs/test/README.md` on `master` does not stand for this run: it builds
the v3 pages from a checkout of `next` without the merge, not from the
merged tree. When the merge brings a change to an English page that has a
Japanese page in `docs/ja/` (`docs/releases/README.md`, for example), the
same pull request updates the Japanese page, because `check-japanese.mjs`
compares the code blocks of the two pages. This keeps the push of the
merge from stopping the deploy of the site on the checks of the merged
tree.

The layout and wrapping checks of the site (`check-styles.mjs`,
`check-japanese-lines.mjs`) measure two patterns only, PC at full screen
(1440px, Chromium) and iPhone Safari (402px, WebKit); no other widths,
browsers or font combinations are added to the checks. The home page,
whose words stand over a picture that fills the window, is the one exception:
`check-home-interaction.mjs` also measures it in ten more windows, from 320
by 640px to 1920 by 1080px, in both engines, and `check-home-film.mjs` reads
the contrast of its words in eight.
`site/scripts/lib/patterns.mjs` holds them.

The badges of the strip of the two v2 index pages (the workflows `test`,
`valgrind-nightly`, CodeQL and zizmor,
from GitHub, and OpenSSF Best Practices, from bestpractices.dev) are the
only images of the site from other origins; the license badge is a file of
the site. The read-only browser context
(`scripts/lib/read-only-browser.mjs`) still allows only same-origin GET
requests; a caller may name exact image URLs whose GET it answers from a local
fixture instead of the network. The local browser checks of `npm run
check:ci` (`check-project-badges.mjs`, `screenshots.mjs`,
`screenshots-live.mjs --local`) and `check-layout-parity.mjs` serve those
URLs from the stand-ins of `scripts/lib/project-badges.mjs`, so a slow or
failing service cannot hold them. `check-project-badges.mjs` also loads each index
page with the external images refused and checks that the strip keeps its
box. Only `check-live.mjs`, after the deploy, fetches the real images, and
retries each three times before it reports a problem.

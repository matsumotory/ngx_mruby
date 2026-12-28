# ngx_mruby v3 plan

Status: in effect. Section 7 records the eleven decisions adopted on
2026-10-03, with the priority in section 6. The agent proxy became the
scheduled use case of v3 on 2026-10-04, with the protocol scope in
section 7, items 12 and 13. Written 2026-10-03 from a read of the code at `master` (78e2f89,
four commits after v2.7.0) and a survey of primary sources dated up to
2026-10-03. Amended 2026-10-04 for the agent proxy, from measurements on
`next` and primary sources fetched that day, in these places: the
introduction of section 4 and its last subsection, "Agent proxy: the v3
use case"; the Pillar F and Pillar G rows; the heading, the priority
paragraph and steps 2, 4, 7 and 8 of section 6; the heading and
introduction of section 7, its items 12 and 13 and the open question after
them; and the related lines of sections 1, 3.5, 8 and 9. The agent proxy
rows of step 4 and the parallel start of parts (a) and (c) of step 7 were
decided on 2026-10-29 (section 7, item 15). The order inside step 7 and
the condition that step 7 adds for `v3.0.0-rc.1` and v3.0.0 were decided
on 2026-12-03 (section 7, item 16). The condition that step 8 adds for
`v3.0.0-rc.1` was decided on 2026-12-07 (section 7, item 17), when item 3
was amended as well; the targets in section 8 stay proposals. Items 1 and 6 of section 7 were amended and item 15 adopted on
2026-10-29. Item 13 of section 7 and the paragraph "Protocol scope" of
section 4 were amended on 2026-12-09 to include the Gemini API. The handler-code frame decision of 2026-10-15 is recorded in
section 7, item 14 (#502). Item 20 of section 7, adopted on 2026-12-20,
adds step 9 of section 6, four AI gateway capabilities before v3.0.0,
with their rows in section 4; it was amended on 2026-12-21, and
`v3.0.0-rc.5` is the release candidate that has the four. Facts cite a file and line or a URL with its
date. Statements marked "unverified" come from reading code only and still
need a build and a test. The state of each step is in `docs/HANDOFF.md`,
Queue.

Next step: `v3.0.0-rc.6`, with the results of v2.8.3 that scripts need at the
move to v3 (500 for `mruby_set` code that refuses a request with a call that
raises there, and the methods in `mrbgems/core-ext`) and the other
corrections of its notes ([v3.0.0.md](../releases/v3.0.0.md)); then v3.0.0.
Each comes after the check of "Before the tag" in `docs/releases/README.md`,
and after v3.0.0 come the steps of
[Promoting v3 to master](../DEVELOPMENT.md#promoting-v3-to-master).
`v3.0.0-rc.5`, published on 2026-12-26, has the four parts of step 9 of
section 6: the MCP gateway parts ([mcp-gateway.md](archive/mcp-gateway.md)),
`Nginx::Async::HTTP.sub_request` with a method, a body and headers
([sub-request-options.md](archive/sub-request-options.md)), the event filter
that changes events ([sse-event-edit.md](archive/sse-event-edit.md)), and the
signature verification API
([signature-verification.md](archive/signature-verification.md)).

Waits for: the decision to release v3.0.0, which is made at that time (item 19
of section 7, amended on 2026-12-27). No date and no period is set. What has
to hold is that no defect reported against the last release candidate blocks
the release.

Security-relevant details found during the code read are deliberately not in
this document. They are tracked in the repository's private security advisory
(see `SECURITY.md`, added by #531).

## 1. Purpose

When this plan was written on 2026-10-03, ngx_mruby v2 embedded mruby 3.3.0
into nginx and its newest release was v2.7.0 (2024-11-07). Much of its build,
tests, documentation, examples and default dependency selection dated from
2014 to 2019. The development policy adopted on 2026-10-03 is:

- **v3** (branch `next`) is the base for the next generation of ngx_mruby.
  It is aligned with the 2026 technology background: mruby 4.x, nginx
  1.30/1.31, OpenSSL 3.5 LTS and 4.x, container-first distribution, generated
  and bilingual documentation, examples that run, a modern site, videos,
  memory and performance tests, and a development process that agents and
  humans can follow.
- **v2** (branch `master`, mirrored to `v2.x` until v3 is promoted) keeps
  compatibility for existing users and receives only security fixes, nginx
  version tracking and build fixes.

The owner adopted the v3 direction on 2026-12-08 (section 7, item 18).
**Develop v3 specifically for the AI gateway layer** of applications that
combine models, agents and MCP components. The owner's working hypothesis
is that HTTP forwarding becomes basic infrastructure as more of the
operator's control moves to the layer that connects those components.
The gateway is where operators apply authentication, routing, limits and
observation. nginx handles transport. ngx_mruby runs the policies that need
to inspect requests, selected events or outcomes.

The model API relay, adopted on 2026-10-04 and implemented in
v3.0.0-beta.1, is the first part of that direction. It gives v3 a concrete
configuration to build and measure (section 4, "Agent proxy: the v3 use case", and section 7,
items 12 and 13). MCP tool policy and other uses of the layer remain in
the [edge-control proposal](edge-control.md). Item 20 of section 7 adds
four capabilities for those uses before v3.0.0: the MCP gateway parts,
`sub_request` with a method, a body and headers, an event filter that
changes events, and an API that verifies signatures. The
[beta.1 report](https://research.sakura.ad.jp/blog/ngx-mruby-v3-beta1-report)
describes the implementation and measurements at that release.

This document records the facts the plan rests on, the candidate changes for
v3 grouped by pillar, the v2 policy, the order of work, and the adopted
decisions.

## 2. Where ngx_mruby stands (2026-10-03)

### 2.1 Code

- `src/` is about 6,900 lines of C: `src/http/` 5,409 (largest file
  `ngx_http_mruby_module.c`, 2,150 lines) and `src/stream/` 1,533. HTTP and
  stream are separate code paths with copied functions.
- One `mrb_state` per `http {}` block, created in the master process when the
  configuration is parsed (`ngx_http_mruby_module.c:323-355, 977-990`). All
  servers, locations, SSL handshake handlers and `mruby_init*` code share it;
  workers inherit a `fork` copy. Global variables, constants and `Userdata`
  therefore persist across requests inside a worker (`README.md:91` says the
  per-request global table is freed; it is not: only `mrb->exc` is cleared,
  `ngx_http_mruby_module.c:711-714`). stream has its own `mrb_state` per
  `stream {}` block.
- Twelve phase handlers (6 phases x file/inline) are registered whether or not
  a location uses mruby (`ngx_http_mruby_module.c:622-705`). Inline `*_code`
  is compiled once; file handlers are recompiled on every request unless
  `cache` or `mruby_cache on` is set (`:827-838, 911-934`).
- The Ruby APIs do not take their request or connection from one
  per-request or per-connection context type; the documentation is the only
  guard on which phase an API may be used in. v3 introduces such a type
  (Pillar B).
- `ngx_mrb_finalize_rputs` (`ngx_http_mruby_core.c:84-111`) applies one rule
  for every phase and is the common cause of five long-standing issues: an
  exception after `Nginx.rputs` returns 200 with a partial body, `Nginx.return
  200` without a body becomes 500 (#200, #225), a body with a non-200 status
  is discarded (#484), the async resume path overwrites 500
  (`ngx_http_mruby_async.c:116-132`), and the recursion inside a header filter
  (#206).
- Async is Fiber-based. The registration of fibers with the GC, the cleanup
  when a request or session ends, and the clearing of the interpreter's error
  state are handled differently on each path (HTTP sleep, HTTP subrequest,
  stream sleep), so v3 unifies them (Pillar B). Objects reachable from GC
  roots are not reported by valgrind. The compiled handler `RProc` is mutated
  per request through `mruby/internal.h` (`ngx_http_mruby_async.c:48-50`).
- HTTP and stream keep separate copies of code loading, fiber run and
  resume, sleep, upstream switching, error logging and the
  duplicate-directive check. v3 moves them into one common layer so each
  change is made once (Pillar B).
- v3 gives each filter handler pointer the type of the handlers assigned to
  it (Pillar B).
- Output filter handler pointers are not merged from `server {}` to
  `location {}` (`ngx_http_mruby_module.c:532-561`), so a filter written at
  server level does not run inside a location (unverified at runtime).
- Supported nginx versions are inconsistent: stream `add_listener` uses the
  1.25.5+ API unconditionally since 9a0f82b (2024-11), `docs/install` says
  1.11.5+, the code still has nginx 1.2/1.3 branches
  (`ngx_http_mruby_module.c:810`), and CI tests 1.26.2 to 1.31.5.

### 2.2 Dependencies and build

- Bundled mruby is 3.3.0 (`mruby/include/mruby/version.h`), last synced
  2024-03-11. Upstream is 4.0.0 (2026-04-20) with 4.1.0-rc2 (2026-09-11).
- Bundled `ngx_devel_kit` is 0.2.15 (2018-06); upstream is v0.3.4
  (2025-02-19).
- `build_config.rb` fetches 12 third-party mrbgems from GitHub branch heads
  with no commit pin and no committed lock file; `hiredis` and `vedis` are
  cloned unpinned inside `mrbgem.rake` files. `mruby-redis` was removed from
  the default build on 2026-09-02 (7256106, unreleased) because `hiredis`
  changed; docs and the auto-ssl example still assume `Redis`.
- `auto-ssl` depends on `pyama86/mruby-acme-client`, an ACMEv1 client
  (`new-reg`, `new-authz`); Let's Encrypt turned ACMEv1 off in 2021-06. It
  also pulls GPL-licensed `mruby-polarssl` into the default `libmruby`.
- `Dockerfile` is `ubuntu:18.04`; `.travis.yml` is unused; `configure.in`
  does not look in `/opt/homebrew` for OpenSSL.

### 2.3 Tests and CI

- Tests are integration tests only: `test.sh` builds nginx, starts it with
  `master_process off` and one worker, and runs `test/t/ngx_mruby.rb` (98
  assert blocks, 210 `assert_*` calls) over HTTP/1.0.
- valgrind runs with no options and its result is not part of the exit status
  (`test.sh:138-147`); CI on `master` passes with `definitely lost: 8 bytes`,
  `possibly lost: 86,208 bytes`.
- CI (`.github/workflows/test.yml`) runs on push only, on `ubuntu-22.04`, 16
  cells (4 nginx x static/dynamic x OpenSSL from source), OpenSSL 1.1.1w
  only. No sanitizer, fuzzing, load, soak, RSS, reload or multi-worker test.
- 15 directives and about 20 Ruby methods have no test; `mrbgems/*/test` are
  empty. `test.sh` runs `killall nginx` and uses fixed ports, so only one run
  per machine is possible.

### 2.4 Documentation

- Directive contexts in `docs/directives/README.md` differ from the
  implementation (implementation also allows `http` and `if in location`);
  eight directives have no section; `docs/use_case` still shows
  `mruby_output_filter`, removed in v1.17.2; several Ruby examples do not
  parse; `LOG_ALERT` and `LOG_EMERG` descriptions are swapped; example output
  shows nginx 1.4.4 and module version 0.0.1.

### 2.5 Users (public evidence)

- 998 stars, 114 forks. Seven releases in 2023-2024, none since. No commits
  in 2025. Contributors since 2023: pyama86, dearblue, buty4649, sawanoboly.
- GitHub code search (default branches only): `mruby_content_handler` 103,
  `mruby_access_handler` 36, `mruby_set_code` 31, `mruby_rewrite_handler` 30,
  `mruby_ssl_handshake_handler` 22, `mruby_output_body_filter` 11,
  `mruby_stream` 9.
- Production use with evidence: GMO Pepabo (dynamic certificates, rate limit,
  waiting room using `Nginx::Async::HTTP.sub_request`; tech.pepabo.com
  2021-03-22, PHPerKaigi 2024), TMDB (#505, Redis), a user whose production
  build broke when the v2.7.0 tag was renamed (#527).
- No distribution packages (Debian, Alpine, Homebrew, FreeBSD ports). Docker
  Hub images are stale (2019-2022). Most issues since 2023 are build
  failures (#519, #521, #524, #526).

## 3. The 2026 technology background

All claims below were checked against the cited page on 2026-10-03.

### 3.1 nginx

- Mainline 1.31.8 (2026-10-22 JST), stable 1.30.6 (2026-10-15 JST); legacy
  1.28.3, 1.26.3 (nginx.org/en/download.html, read 2026-10-29). 1.31.7 and
  1.30.6 (both 2026-10-15 JST) are security releases with fixes for five
  vulnerabilities, among them two buffer overflows (nginx.org/en/security_advisories.html;
  GitHub releases of nginx/nginx). A new stable branch appears every April;
  fixes after 1.30.0 went only to 1.30.x and 1.31.x. 2026 had several
  security releases (nginx.org/en/security_advisories.html).
- 1.30 brought Early Hints, HTTP/2 to upstreams, Encrypted Client Hello,
  upstream sticky, MPTCP, and `proxy_http_version 1.1` with keepalive by
  default. 1.31 brought a forward proxy module, `least_time`, PROXY protocol
  v2 for stream, a control API, predicate locations and `ngx_http_json_module`
  (nginx.org/en/CHANGES).
- A dynamic module loads only if `nginx_version` matches to the patch level
  and `NGX_MODULE_SIGNATURE` matches (`src/core/ngx_module.c:170-177`).
  1.31.3 broke binary compatibility for modules using script codes; 1.31.4
  restored it. ngx_mruby does not use those APIs.
- Official packages ship njs, otel and acme as separate dynamic-module
  packages built per nginx version; the official Docker image builds
  third-party modules through `nginx/docker-nginx/modules` (`source`,
  `build-deps`, `prebuild`). ngx_mruby is not in `pkg-oss`.
- njs 1.0.0 (2026-06-23) deprecated its own engine in favour of QuickJS
  (ES2023) and reuses contexts across requests; without reuse its benchmark
  drops 94.3% (blog.nginx.org 2025-07-10). njs has `js_access`,
  `js_set`, filters, `js_periodic`, shared dicts and `ngx.fetch`, but no
  SSL handshake hook.
- nginx-acme (Rust, `ngx-rust`) v0.4.1 (2026-05-01) supports http-01 and
  tls-alpn-01, ARI and profiles; no dns-01, no wildcard or regex
  `server_name`, no on-demand issuance at handshake. Certificates are passed
  through `$acme_certificate`.
- `ssl_certificate` accepts variables since 1.15.9, `data:` since 1.15.10,
  and `ssl_certificate_cache` since 1.27.4. nginx sets `SSL_CTX_set_cert_cb`
  when `ssl_certificate` has a variable (`ngx_http_ssl_module.c:818`);
  ngx_mruby sets the same callback on the same `SSL_CTX`
  (`ngx_http_mruby_module.c:427`), so the two cannot be combined on one
  server. nginx has no handling of `SSL_ERROR_WANT_X509_LOOKUP`, so an
  asynchronous certificate callback needs its own design.

### 3.2 Where nginx runs

- W3Techs 2026-10-03: Cloudflare Server 31.2%, Nginx 30.8%, Apache 21.9%
  (counted from the `Server` header, so origins behind Cloudflare are not
  counted). `.jp` domains: Nginx 53.6%. Netcraft July 2026: nginx runs
  43.9% of web-facing computers; OpenResty grew by 39.5 million sites that
  month.
- Kubernetes `ingress-nginx` retired in March 2026 (archived 2026-03-23)
  with one or two maintainers and the snippet annotations named as a security
  reason; the recommended replacement is the Gateway API. Users moved to
  Cilium, Traefik, Istio and Envoy Gateway (CNCF 2026-04-02).
  Cloudflare replaced its nginx/OpenResty edge with Rust (Pingora 2022,
  FL2 2025). Istio ambient uses Envoy and ztunnel. NGINX Unit was archived
  on 2025-10-08.
- Conclusion for v3: the primary deployment targets are the official nginx
  container images (Debian and Alpine, 1B+ pulls) and nginx as the origin or
  reverse proxy on VMs and PaaS. Being an ingress controller data plane,
  a CDN edge or a service-mesh sidecar is out of scope.

### 3.3 mruby

- 4.0.0 (2026-04-20) and 4.1.0-rc2 (2026-09-11); no maintenance releases on
  3.x. 4.0 C API: `mrb_alloca` to `mrb_temp_alloc`, `mruby/ext/io.h` to
  `mruby/io.h`, `MRB_NO_PRESYM` removed, `mrb_open()` returns a state with
  `exc` set on failure (`MRB_OPEN_FAILURE()`), ROM method tables, 19 listed
  memory-safety fixes. 3.4: `MRB_FROZEN_P` to `mrb_frozen_p`, `private` and
  `protected` implemented, `initialize` always private.
- 4.1 (NEWS.md): Prism compiler replaces `parse.y`; `mrb_gc_register` counts
  registrations; `mruby-regexp`, `mruby-env`, `mruby-process`,
  `mruby-signal` join core; `mrbc_context` becomes `mrb_ccontext` with
  compatibility aliases. The fiber, GC arena and load APIs ngx_mruby uses
  are still declared in 4.1.0-rc2.
- CVE-2025-7207, CVE-2025-13120 and CVE-2026-1979 cover mruby up to 3.4.0;
  CVE-2025-12875 is recorded against 3.4.0 only. All require processing
  attacker-supplied Ruby source. CVE-2026-79590 affects the Prism compiler on
  master after 4.0.0, not the 4.0.0 tag (issue #7032).
- Third-party gems: `iij/mruby-env`, `mruby-dir`, `mruby-process` last
  pushed 2018-2019 and a 2025 compatibility PR was closed unmerged;
  `mattn/mruby-json` and `mruby-onig-regexp` are active;
  `mruby-secure-random` (2020) has an open CSPRNG issue; `mruby-mutex` 2017,
  `mruby-uname` 2014.
- mruby had 3,526 commits and 796 merged PRs in the last 12 months; Groonga
  tracks mruby master in production. h2o's bundled mruby stopped at 3.1
  (2022).

### 3.4 TLS

- OpenSSL support ends: 3.4 on 2026-10-22, 3.6 on 2026-11-01, 4.0 on
  2027-05-14; 3.5 is LTS until 2030-04-08; 3.0 and 1.1.1 are unsupported
  (openssl-library.org release strategy). 3.5 defaults to X25519MLKEM768;
  Chrome 131, Firefox 132 and iOS 26 send it by default. 4.0 removed ENGINE
  and adds ECH (RFC 9849); nginx `ssl_ech_file` needs OpenSSL 4.0.
- nginx QUIC needs OpenSSL 3.5.1+ for 0-RTT; CVE-2026-90439 affected HTTP/3
  with OpenSSL 3.5.0 or older.
- Certificate lifetimes: 200 days from 2026-03-15, 100 from 2027-03-15, 47
  from 2029-03-15 (CA/B Forum BR 2.3.0, section 6.3.2). Let's Encrypt moves
  to 45 days (2026-05-13 for the `tlsserver` profile), offers 6-day and IP
  certificates, stopped OCSP on 2025-08-06, and recommends ARI (RFC 9773).
- Consequence: `auto-ssl` cannot work against Let's Encrypt today, and any
  certificate-lookup design must refresh without a reload.

### 3.5 Scripting in proxies

- OpenResty 1.31.1.1 (2026-06-05) tracks nginx 1.31 and OpenSSL 3.5 and added
  `proxy_ssl_verify_by_lua` and stream certificate hooks. Its strength is
  cosockets (non-blocking sockets on the nginx event loop) and the
  `lua-resty-*` ecosystem.
- Envoy has stable Lua filters and dynamic modules (Rust/Go/C++ SDKs) with an
  ABI stability policy. Proxy-Wasm on nginx is weak: Kong's
  `ngx_wasm_module` has no commits since 2025-04 and Kong removed its Wasm
  support in 3.11. HAProxy 3.4 ships Lua 5.5, native OpenTelemetry and ACME.
- Cloudflare's stated reasons for leaving Lua (untyped, large dynamic code
  base hard to reason about) apply to any embedded scripting layer. The
  position for ngx_mruby v3 is therefore the small decisions that nginx
  configuration cannot express: authentication, routing, rate limiting,
  observability attributes, and certificate selection from external stores.
  Not an application platform. The agent proxy adopted as the v3 use
  case on 2026-10-04 (section 4) is a complex proxy built from these
  decisions, for the traffic of LLM agents: Ruby decides per request and per
  listed stream event, and nginx's proxy module moves the bytes.

### 3.6 Documentation, examples, video

- Starlight 0.42 (Astro 7) has built-in i18n and CJK spacing; Docusaurus
  3.10 is the last 3.x before v4; Material for MkDocs is maintenance-only
  (successor Zensical 0.1.0 planned 2026-11-05); VitePress 2 is still alpha.
- Diátaxis (tutorials, how-to, reference, explanation) is used by nginx.org,
  Caddy and Envoy in the same order: Getting Started, how-to, reference.
- mruby generates its Ruby API reference with YARD + yard-mruby and its C
  reference with Doxygen.
- `docker/awesome-compose` pairs each example with a `compose.yaml` and a
  README stating the expected output.
- Remotion has official agent skills (`remotion-dev/skills`) and is free for
  individuals and companies of up to three employees; larger companies need a
  Company License. HyperFrames (Apache 2.0) is the alternative.

### 3.7 Development process for C nginx modules

- nginx's own CI runs an ASan cell with `-O1 -g -fsanitize=address
  -fno-omit-frame-pointer -DNGX_DEBUG_PALLOC -DNGX_DEBUG_MALLOC`,
  `ASAN_OPTIONS=detect_odr_violation=0:report_globals=0:detect_leaks=0` and
  `sysctl vm.mmap_rnd_bits=28`; PRs run `nginx-tests` with `prove`.
- `nginx-tests` can run against a binary with `TEST_NGINX_BINARY`,
  `TEST_NGINX_MODULES` and `TEST_NGINX_GLOBALS_*`.
- mruby is in OSS-Fuzz (ASan, MSan, UBSan). ClusterFuzzLite runs fuzzing in
  GitHub Actions for projects not accepted by OSS-Fuzz.
- GitHub supports SHA-pinning policies for actions, artifact attestations
  (SLSA Build L2/L3), Immutable Releases (GA 2025-10-29) and Dependabot for
  actions. mruby's `MRuby::Lockfile` records gem commits in
  `build_config.rb.lock`. Debian Policy forbids network access during build.
- `wrk` and `wrk2` are unmaintained; `oha` 1.16 (HTTP/1.1, 2, 3) and
  `h2load` are current. Shared CI runners vary by more than 30% in
  throughput, so throughput benchmarks are recorded, not gated. Instruction
  counts measured with callgrind do not depend on the runner's speed: two
  builds of the same code, measured one after the other on the runner,
  differed by at most about 0.05% per scenario in six runs
  (`docs/test/README.md`, "Performance comparison with callgrind"), so they
  can be gated against thresholds of a few percent. `/proc/<pid>/smaps_rollup` gives `Pss`
  for soak-test leak detection.

## 4. v3 candidates by pillar

Compatibility impact uses four values: **none** (internal), **additive**
(new API or directive, old ones unchanged), **behavior** (same API, different
result; needs a migration note), **breaking** (removal or new requirement).

The rows that the agent proxy adds to Pillars B, C and F are listed with the
use case in "Agent proxy: the v3 use case" at the end of this section.

### Pillar A: runtime and dependencies

| Candidate | Impact | Evidence |
|---|---|---|
| Bundle mruby 4.1.0 (4.1.0-rc2, which contains the #7032 fix, until 4.1.0 is tagged). Rewrite `build_config.rb` to select gems explicitly instead of `full-core`; replace `iij/mruby-env`, `-process`, `-dir` with core gems; choose between core `mruby-regexp` and `mruby-onig-regexp`. Done on `next`: the core gems are selected by name since [#559](https://github.com/matsumotory/ngx_mruby/pull/559), which also takes `Dir` from the core `mruby-dir`; [#678](https://github.com/matsumotory/ngx_mruby/pull/678) bundled 4.1.0-rc2, [#917](https://github.com/matsumotory/ngx_mruby/pull/917) 4.1.0 and [#988](https://github.com/matsumotory/ngx_mruby/pull/988) 4.1.1, the security release of 4.1; `ENV` and `Process` come from the core `mruby-env` and `mruby-process` since [#766](https://github.com/matsumotory/ngx_mruby/pull/766); `mruby-onig-regexp` stays and the core `mruby-regexp` is left out (item 1 of section 7). | breaking (Ruby-level: `private`/`protected`, `initialize` private, regex engine) | 3.3, 2.2 |
| Pin every third-party gem by commit and commit `build_config.rb.lock`; move toward a source tarball that builds without network. | behavior (same tag now builds the same binary) | 3.7, 2.2 |
| Update `ngx_devel_kit` to v0.3.4 via `update-devkit-subtree`. | none | 2.2 |
| Require nginx 1.30 stable and 1.31 mainline; remove `nginx_version` branches older than 1.25.5; raise the floor each April. Done on `next` in [#789](https://github.com/matsumotory/ngx_mruby/pull/789): the full `build` matrix of `.github/workflows/test.yml` builds only the newest patch versions of the two lines (nginx 1.31.11 and 1.30.9 now; 1.31.8 and 1.30.6 when #789 merged), the 13 `nginx_version` branches of `src/` for versions older than 1.25.5 are removed, and `docs/install/`, `docs/reference/build.md`, README and the v3.0.0 release notes state the floor. The yearly raise is left: each April a pull request moves the matrix and the docs to the new stable and mainline lines. | breaking (older nginx) | 3.1, 2.1 |
| Require OpenSSL 3.0 or later; test and recommend 3.5 LTS; test the newest 4.x release (4.1.1 now); drop 1.1.1 (item 3 of section 7, amended on 2026-12-07). Check ngx_mruby and bundled gems for ENGINE or removed APIs. Done on `next`: the gems of `mrbgems/` need OpenSSL 3.0 since [#771](https://github.com/matsumotory/ngx_mruby/pull/771), and [#958](https://github.com/matsumotory/ngx_mruby/pull/958) adds the cell of the full `build` matrix that builds OpenSSL 4.1.1; `src/`, `mrbgems/` and `build_config.rb` call no ENGINE API, and the default build, the third-party gems included, compiles and links against 4.1.1 and passes the suite (#958). | breaking (older OpenSSL) | 3.4 |
| Replace `mruby-secure-random` with a small gem over `RAND_bytes`/`getrandom`; reimplement `mruby-digest` over OpenSSL 3 EVP or find a maintained one; drop `mruby-vedis` and `mruby-localmemcache` from the default list. Done on `next`: #766 dropped `mruby-vedis` and `mruby-localmemcache`, and #771 replaced the two gems with `mrbgems/secure-random` (`RAND_bytes`) and `mrbgems/digest` (EVP and `EVP_MAC`). | breaking (default gem set) | 3.3 |

### Pillar B: core design

| Candidate | Impact | Evidence |
|---|---|---|
| Introduce one execution-context type per request (HTTP) and per connection (stream, SSL handshake) and derive every Ruby API from it. Calling an API outside the phase it is designed for raises a Ruby exception. The [core stabilization](archive/core-stabilization.md) (implemented on `next`, 2026-11-02) keeps the record of a waiting handler in the module context of the request or the stream session; the execution-context type (`ngx_mrb_exec_t` in `src/common/ngx_mruby_exec.h`) and the exceptions of the Ruby API outside its phases are done by [#826](https://github.com/matsumotory/ngx_mruby/pull/826), with the per-request store `Nginx::Request#store` by [#832](https://github.com/matsumotory/ngx_mruby/pull/832) (section 2.1 of [the proposal for the rest of the core before alpha.1](archive/core-alpha1.md)). serves: [`mcp-tool-authorization`](edge-control.md#mcp-tool-authorization). | behavior (code that "worked by accident" in the wrong phase now raises) | 2.1 |
| Redesign response finalization per phase: allow `Nginx.return 200` with an empty body, allow a body with any status, return 500 when an exception follows `rputs`, make `Nginx.return` type-independent of `headers_out.status`, fix the header-filter recursion. The end of a handler after a wait is implemented by the [core stabilization](archive/core-stabilization.md) (2026-11-02). serves: [`mcp-tool-authorization`](edge-control.md#mcp-tool-authorization), [`mcp-next-step-guidance`](edge-control.md#mcp-next-step-guidance). | behavior (#200 is fixed on `next` by #574; #225 is fixed by #566 on v2 and by #574; #206 is fixed in v2.7.1; #484 was closed on 2026-10-04 with the answer to use `error_page`; an exception after `rputs` answers 500 since v2.7.1, and output followed by a status below 300 is sent since v2.7.2 (#594); `Nginx.return` is independent of `headers_out.status` since #715 and #720 (Q6 of [core stabilization](archive/core-stabilization.md), 2026-11-01), and a rewrite or server rewrite handler that ends without `Nginx.return` goes on as with `NGX_DECLINED` since #720 (decision (b) of 2026-10-04); a body with any status is sent with that status since [#779](https://github.com/matsumotory/ngx_mruby/pull/779) and [#783](https://github.com/matsumotory/ngx_mruby/pull/783) (section 2.12 of [core-alpha1.md](archive/core-alpha1.md))) | 2.1 |
| One fiber lifecycle for HTTP and stream: register once at start, unregister once in the pool cleanup; `sub_request` returns the response directly (`last_response` kept); clear `mrb->exc` on every exit path of `ngx_mrb_run` and `post_fiber`; raise when async APIs are used outside supported phases; replace the `RProc` mutation with public mruby API. For HTTP, registering once (#547), clearing `mrb->exc` (#550) and refusing async APIs where a handler cannot wait (#551) are in v2.7.1, and `Nginx::Async.sleep` in a content handler in v2.7.3. The rewrite of how resumed handlers end lands here, on `next` (item 15 of section 7). The GC roots: the design adopted on 2026-10-31 keeps the fibers in one holder per mrb_state, registered once, before the update to mruby 4.1.0-rc2 (#678), whose counted GC roots make each registration cost more; #682 does it for HTTP and stream. Done on `next` by the [core stabilization](archive/core-stabilization.md) (#714, #715, #722, #727, #728, #735; 2026-11-02): the stream path, `sub_request` returning the response, the `RProc` prepared once, `mrb->exc` cleared in the one resume function, and the end of resumed handlers by nginx's phase checkers. A wait that starts in a handler that nginx runs inside another mruby call (the location of an internal redirect that an `mruby_set` handler, a log handler or a filter makes inside the Ruby call) is done by [#833](https://github.com/matsumotory/ngx_mruby/pull/833), which raises for a local `Nginx.redirect` inside another mruby call and removes `ngx_mrb_post_fiber` (section 2.9 of [core-alpha1.md](archive/core-alpha1.md)). | behavior (async errors become 500; fewer leaks) | 2.1 |
| Common layer for HTTP and stream (code loading, fiber run/resume, sleep, upstream switching, error logging, duplicate directive check) so a fix lands once. The fiber part (run and resume, the sleep timer, the GC root slot) is `src/common/ngx_mruby_fiber.c` since #714 ([core stabilization](archive/core-stabilization.md)), and the checks, the parse and the per-peer store of the two upstream server setters are `src/common/ngx_mruby_upstream.c` by [#788](https://github.com/matsumotory/ngx_mruby/pull/788), and the logging of an exception and the body of `Nginx.log` are `src/common/ngx_mruby_log.c` by [#796](https://github.com/matsumotory/ngx_mruby/pull/796), with the calls of `inspect` and `backtrace` there protected by [#799](https://github.com/matsumotory/ngx_mruby/pull/799), and the code of a directive, its compile and the reload of a file without cache are `src/common/ngx_mruby_code.c` by [#825](https://github.com/matsumotory/ngx_mruby/pull/825), and both modules set the code of a directive and refuse a second one with `ngx_mrb_code_set` in the same file by [#834](https://github.com/matsumotory/ngx_mruby/pull/834). | none | 2.1 |
| Headers: `delete` matches the full name and removes all matches; builtin headers (`Content-Type`, `Content-Length`, `Location`, `Date`) are kept in sync with `headers_out`; setters accept non-String via `to_s` or raise `TypeError`. Done on `next` by [#855](https://github.com/matsumotory/ngx_mruby/pull/855) (section 2.2 of [core-alpha1.md](archive/core-alpha1.md)), with `Content-Length` as nginx's own field by [#874](https://github.com/matsumotory/ngx_mruby/pull/874). | behavior | 2.1 |
| `Nginx::Var`: one setter implementation shared by `set` and assignment through `method_missing`, built on the execution-context type. Done on `next` by [#854](https://github.com/matsumotory/ngx_mruby/pull/854) (section 2.3 of [core-alpha1.md](archive/core-alpha1.md)): unknown and unchangeable variables raise. | behavior (minor) | 2.1 |
| Give filter handler pointers the type of their handlers; merge filter handler pointers so server-level filters apply in locations; register phase handlers only where a directive exists; mark cached procs with `mrb_gc_register` (done by [#825](https://github.com/matsumotory/ngx_mruby/pull/825) with a slot of the GC root holder for each compiled proc, section 2.6 of [the proposal for the rest of the core before alpha.1](archive/core-alpha1.md)); done for the pointers, their merge and the phase handlers by [#835](https://github.com/matsumotory/ngx_mruby/pull/835). | behavior (server-level filters start applying) | 2.1 |
| Table-driven directive definitions (file/inline pairs) so adding a field touches one place. `NGX_HTTP_MRUBY_CODE_TABLE` and `NGX_STREAM_MRUBY_CODE_TABLE` by [#834](https://github.com/matsumotory/ngx_mruby/pull/834). | none | 2.1 |
| Request/response naming: add `Nginx::Request#response_content_type` style accessors; keep old names as aliases. #411 was closed on 2026-10-04 (renaming is a breaking change that is not scheduled; the request's value is `headers_in['Content-Type']`), and #410 was closed as by design (the `:authority` value carries no userinfo). | additive | 2.5 |

### Pillar C: capabilities for 2026

| Candidate | Impact | Evidence |
|---|---|---|
| Non-blocking socket API on the nginx event loop with a per-worker connection pool (Redis, HTTP APIs, certificate stores). Evaluate mruby 4.0 `mruby-task` with an nginx HAL versus extending the Fiber design. This is the prerequisite for Redis, external auth and certificate lookup (#505 and #428 were closed on 2026-10-04 with the answer that connection reuse belongs to the gem). serves: [`mcp-trajectory-logging`](edge-control.md#mcp-trajectory-logging), [`ai-crawler-and-bot-control`](edge-control.md#ai-crawler-and-bot-control), [`semantic-cache`](edge-control.md#semantic-cache), [`log-handler-telemetry`](edge-control.md#log-handler-telemetry). | additive | 3.5, 2.5 |
| Shared dictionary over nginx slab shared memory (like `lua_shared_dict` and `js_shared_dict_zone`) for rate limiting and caches (done by [#898](https://github.com/matsumotory/ngx_mruby/pull/898), designed in [shared-dict.md](archive/shared-dict.md)). serves: [`mcp-burst-control`](edge-control.md#mcp-burst-control), [`mcp-tool-profiles`](edge-control.md#mcp-tool-profiles), [`mcp-progressive-retrieval`](edge-control.md#mcp-progressive-retrieval), [`llm-api-fallback`](edge-control.md#llm-api-fallback), [`ai-crawler-and-bot-control`](edge-control.md#ai-crawler-and-bot-control). | additive | 3.5 |
| `Nginx::SSL`: keep for lookups nginx variables cannot express (external stores, tenant logic, ECH outer SNI); chain with nginx's own `cert_cb` or reject the combination at config time; add an in-process certificate cache with TTL; verify behaviour under HTTP/3 and ECH. Replace `auto-ssl` with examples that combine nginx-acme (fixed names) and an external ACME client with store lookup (on-demand). | breaking (`auto-ssl` removed from `next`) | 3.1, 3.4 |
| Redis: restore as an optional, pinned gem built on the new socket API. mruby-redis is in the default build of `next` again, pinned in `build_config.rb.lock` (#606), and of v2.7.2 (#604); the socket API is not built yet. | additive | 2.5 |
| Read-only TLS facts for Ruby (`$ssl_curve`, ECH status, protocol). | additive | 3.4 |
| stream: `preread` and `content` phase handlers, variables, SNI-based routing; stream APIs share their implementation with HTTP through the common layer (Pillar B). | additive / behavior | 2.1 |

### Pillar D: distribution

| Candidate | Impact | Evidence |
|---|---|---|
| Dynamic module as the default artifact: `--with-compat`, one `.so` per nginx version (stable and mainline, x86_64 and aarch64), built in CI for Debian and Alpine (musl). Static build remains documented. Done (#926): the `.so` reaches users inside the images of the next row, not as release assets ([distribution.md](archive/distribution.md), decision 1). | none | 3.1, 3.7 |
| OCI images on GHCR based on the official nginx images (`load_module`), with provenance and SBOM. Done (#926): `images.yml` builds them for each v3 tag ([distribution.md](archive/distribution.md)). v3.0.0 publishes no `-otel` variant with `ngx_otel_module` (decided on 2026-12-07, decision 2 of that entry under "Decisions" in [HANDOFF](../HANDOFF.md#decisions)): the module is not part of ngx_mruby, nginx.org packages it as `nginx-module-otel`, and [the observability guide](../guides/observability.md) builds it against the nginx that loads it, while each image variant adds builds and checks to every release. | none | 3.1, 2.5 |
| A `nginx/docker-nginx/modules` definition so users can add `ngx_mruby` with `ENABLED_MODULES`. Not now: it needs a `config` that builds mruby by itself; taken up when a user asks ([distribution.md](archive/distribution.md), section 13). | none | 3.1, 2.5 |
| Releases: tag `vX.Y.Z`, draft release with source tarball (gems vendored), attestations and SBOM, then publish; Immutable Releases; never rename a tag (#527). Done (#926) without `.so` assets: `tarball.yml` attaches the tarball to the draft ("The tarball and the images of a v3 release" in [docs/releases/README.md](../releases/README.md)); the owner turns on Immutable Releases before the first release that carries it. | none | 3.7, 2.5 |
| deb/rpm through `pkg-oss` `build_module.sh`; Alpine `_add_module` compatibility by keeping the tarball layout stable. Homebrew out of scope. Not now: both build from `--add-dynamic-module` alone, which ngx_mruby's build does not support ([distribution.md](archive/distribution.md), section 13). | none | 3.7 |

### Pillar E: tests and CI

| Candidate | Impact | Evidence |
|---|---|---|
| Test harness rewrite: no `killall`, pid-managed nginx, configurable ports, readiness check instead of fixed `sleep`, requests sent from CRuby (or Go) rather than from a test-built mruby, HTTP/1.1, HTTP/2 and HTTP/3 clients, `master_process on`, multi-worker and reload cases. | none | 2.3 |
| Required gate: ASan+UBSan build (nginx settings from 3.7) running the whole suite. valgrind moved to nightly with `--error-exitcode`. | none | 3.7 |
| Memory accounting tests: a test-only method exposing the GC root count and arena index; soak test with `oha`/`h2load` recording worker `Pss` and `Private_Dirty` over time with a slope threshold set after measuring. `Nginx::Debug` of the soak build exposes the counts (#542, #605), and the soak records `Pss` and `Private_Dirty` from `smaps_rollup` and bounds their least-squares slope at 8 bytes per request (#867); its clients are CRuby threads, not `oha` or `h2load`. | none | 3.7, 2.1 |
| nginx-tests run against nginx with ngx_mruby loaded, with the modules that its files need: once with nothing configured for ngx_mruby, compared with nginx without it, and once with handlers and filters in every configuration of the suite (`TEST_NGINX_GLOBALS_HTTP`, `TEST_NGINX_GLOBALS_STREAM`) that change nothing, compared with the run without code. The author of a change of the nginx binary, `test.sh` or `test/nginx-tests/` runs it locally before the PR is ready, and the run fails on a test file that fails with ngx_mruby only, or with the code only outside a list with the reasons; CI runs it nightly on `next`, not on PRs (the decision of 2026-11-27 in "Decisions" of `docs/HANDOFF.md`). | none | 3.7 |
| Coverage: tests for the 15 untested directives and ~20 untested methods before touching the core, so v3 refactors are checked against v2 behaviour. | none | 2.3 |
| ClusterFuzzLite with a fuzzer that drives request headers, variables and SNI through mruby handlers. | none | 3.7 |
| Matrix: nginx 1.30.x and 1.31.x current patch, OpenSSL 3.5 and the newest 4.x (4.1.1 now; the 4.1.1 cell of the full `build` matrix since [#958](https://github.com/matsumotory/ngx_mruby/pull/958)), gcc and clang, Ubuntu 24.04, Debian, Alpine, FreeBSD; nightly build against mruby master. Throughput benchmarks recorded with Bencher or github-action-benchmark, not gated. Done: the build and suite against mruby master, `test/mruby-master/run.sh`, which the `mruby-master` workflow runs when it is started by hand ("The suite against mruby master" in `docs/test/README.md`). | none | 3.1, 3.7 |
| Instructions per request (callgrind `Ir`) of the base and the head of each PR that changes the code: release builds, the keep-alive soak scenarios, WARN from 3% and FAIL from 5% more instructions without the GC and without the constant lookups that miss the constant cache of mruby, which depend on where the ireps were allocated, except where the head clears that cache more often (then with the lookups counted) (`test/perf/`, `docs/test/README.md`). Gated through `ci-ok` on `next` (#794) and on `master` (#865): a `FAIL` or `ERROR` row fails it, and a `FAIL` that the owner accepted on the PR passes through a `pull-request` line of `test/perf/accepted.txt`; `master`, whose mruby 3.3.0 has no constant cache, judges the number without GC. | none | 3.7 |

### Pillar F: documentation, site, examples, video

| Candidate | Impact | Evidence |
|---|---|---|
| Site built with Astro and repository-owned routing, schema, layouts and components, without Starlight or a shell-selection flag (5.4 of the site proposal, archived as `archive/site.md`); structured by Diátaxis: Getting Started (runs in Docker in minutes), how-to for the five standard uses (auth, routing, rate limit, observability with `ngx_otel_module`, certificate lookup) and for the agent proxy (below), reference, explanation (lifetimes, phases, what nginx can do without Ruby). English primary, Japanese under `src/content/docs/ja/`. GitHub Pages. | none | 3.6 |
| Generated reference: directives extracted from `ngx_command_t` tables and checked against prose in CI; Ruby API from YARD + yard-mruby; C API from Doxygen. | none | 3.6, 2.4 |
| `examples/<use>/` with `compose.yaml` and README with expected output, each started in CI. Drop the fixtures that reference removed directives or unreachable hosts. The external example that the README linked was dropped by [#623](https://github.com/matsumotory/ngx_mruby/pull/623), which reduced the README. | none | 3.6, 2.4 |
| Introduction video with Remotion (license depends on who produces it) or HyperFrames; form (length, sound, aspect) decided with the owner before production. | none | 3.6 |
| v2 docs frozen at a stable URL (`/v2/` or the GitHub `docs/`), no live version switcher. | none | 3.6 |

### Pillar G: process

| Candidate | Impact | Evidence |
|---|---|---|
| Adopt `AGENTS.md`, `CLAUDE.md`, `SECURITY.md` and the PR template from PR #531; CI on pull requests with `ci-ok` from #530; mirror from #532. | none | existing PRs; done: #530, #531 and #532 were merged on 2026-10-03 |
| semver, pre-release tags, migration guide listing every "behavior" and "breaking" row of this section, those of "Agent proxy: the v3 use case" below included, deprecation warnings one release before removal. | none | 3.1 (njs precedent) |
| Supply chain: SHA-pinned actions, Dependabot, Renovate or a scheduled job for `build_config.rb` gems, `zizmor`, OpenSSF Scorecard recorded, Best Practices badge target. | none | 3.7; done: SHA-pinned actions, Dependabot, the scheduled job for the gem heads, `zizmor` and Scorecard (#530, #599, #611), and the passing level of the Best Practices badge, shown in the README since [#683](https://github.com/matsumotory/ngx_mruby/pull/683) (`master`) and [#691](https://github.com/matsumotory/ngx_mruby/pull/691) (`next`) |
| Trust boundary stated in docs: ngx_mruby executes code written by the operator; multi-tenant code injection is out of scope (the ingress-nginx snippet lesson). | none | 3.2; done: #598, and `docs/security/trust-boundary.md` on `next` |

<a id="agent-proxy-the-v30-use-case"></a>

### Agent proxy: the v3 use case

The agent proxy adopted on 2026-10-04 (section 7, item 12) is the first
implementation of the AI gateway direction. The reference configuration
relays model API calls from AI applications and agents such as Claude Code
and Codex. It authenticates the client, checks the client's model
allowlist and its token and money budgets, chooses the upstream and the
provider credential before the first response byte, relays a long streamed
response as it arrives, reads the token usage from the stream, and charges
the usage to counters that all workers share when the response ends or is
cut. nginx's proxy module moves the bytes, and the event filter calls Ruby
when a configured event is complete. The reference configuration selects
the events that carry usage. Section 8 defines instruction-count
comparisons against the baselines below and covers throughput, latency and
memory per open stream.

**Protocol scope** (section 7, item 13): pass-through of the Anthropic
Messages API, the OpenAI Responses API and the Gemini API
(`generateContent` and `streamGenerateContent` of the Gemini Developer
API, in the scope since 2026-12-09), including their streamed responses
(server-sent events, SSE). The reference proxy below relays the first two;
the API key track of the agent kit (`docs/proposals/agent-kit.md`) relays
the Gemini API for Antigravity CLI, whose stream carries `usageMetadata` in
every event, which the event filter reads as it reads the usage of the
other two. The proxy reads requests (headers and
fields of the JSON body) and the events of a stream that its configuration
lists, one complete SSE event at a time. It changes only what belongs to the
gateway: it replaces the client's credential with the provider's, sets
`Host` and the TLS server name (SNI) for the upstream it chooses, and
answers some requests itself, with its own error responses (401, 403, 429,
504) and with the model list of `GET /v1/models`, the model discovery of
Claude Code's gateway guide, which the reference proxy serves from the
client's model allowlist. It forwards the `anthropic-*` request headers, the
request body fields and every event of a stream in order unchanged. An
upstream error that the proxy passes to the client keeps its body
unchanged; on an upstream 529, the proxy may instead send the request to
the fallback location of another provider (`error_page 529 = @name`,
section 8). It does not reimplement either API and does not translate
between them. Other wire formats (OpenAI Chat Completions) and
upstreams that need translation or request signing (Amazon Bedrock
InvokeModel, Google Cloud rawPredict, AWS SigV4) are not part of the scope.
Neither is the WebSocket transport of the Responses API: nginx relays an
upgraded connection outside the body filters
(`ngx_http_upstream_process_upgraded`, `src/http/ngx_http_upstream.c:3705`
in nginx 1.31.6), so the reference proxy refuses `Upgrade`.

Facts the rows below rest on, checked against the cited page on 2026-10-04
(URLs in section 9):

- Claude Code sends Anthropic Messages requests to a gateway named by
  `ANTHROPIC_BASE_URL`, with the gateway credential in `Authorization`,
  `x-api-key` or both. Its gateway guide ("Claude Code gateway compatibility
  guide", the `llm-gateway-protocol` page) asks a gateway to pass the
  `anthropic-*` request headers and the request body fields through
  unchanged, to inspect bodies without modifying them, to deliver each
  response's full event sequence without dropping, duplicating or
  reordering events, and to forward error response bodies unmodified. With
  model discovery turned on (it is off by default), Claude Code asks the
  gateway for its models with `GET /v1/models?limit=1000`, with a timeout of
  3 seconds by default that `CLAUDE_CODE_GATEWAY_MODEL_DISCOVERY_TIMEOUT_MS`
  changes, and treats a redirect as a failure ("Model discovery"). Through a
  gateway, Claude Code aborts a stream after 300 seconds without a byte and
  runs no first-byte deadline ("Network configuration"); it waits for the
  response headers up to `API_TIMEOUT_MS`, 600,000 ms by default ("Errors").
- A Messages API request can be up to 128 MB (API "Errors", request size
  limits, read 2026-12-26; 32 MB before 2026-10-28). In a stream,
  `message_start` carries the first usage values and `message_delta` the
  cumulative ones: the output tokens are known at the end ("Streaming messages").
- Codex speaks only the Responses API: it rejects `wire_api = "chat"`, and a
  custom provider uses the WebSocket transport only when
  `supports_websockets` is set, which defaults to false
  (`codex-rs/model-provider-info/src/lib.rs`). A Responses stream ends with
  `response.completed`, `response.incomplete` or `response.failed`, each of
  which carries the whole `Response` object (`openapi.yaml` of
  `openai/openai-openapi`).
- nginx arms `proxy_read_timeout` both for the wait for the response header
  (`ngx_http_upstream_send_request`, `src/http/ngx_http_upstream.c:2269` in
  nginx 1.31.6) and between two reads of an unbuffered body
  (`ngx_http_upstream_process_non_buffered_request`, :4072), so a first-byte
  deadline shorter than the idle timeout of a stream needs a module.
  `limit_req` counts requests and `limit_conn` connections; neither counts
  tokens.

**What is on `next`.** The harness for the use case came with #554.
`test/soak/mock_llm.rb` is a mock upstream that answers like the Messages
API and the Responses API: streams of a given length, a hold or a reset
after a given event, an error status before the first event, and for
Responses the terminal event (`docs/test/README.md`, "Mock LLM
upstream"). The soak lane (#542, #557, #600) runs four scenarios in front of it
in the required `soak` job: `agent_stream`, `agent_client_abort`,
`agent_upstream_reset` and `agent_responses_stream`; the first three passed
their checks in three runs on aarch64 and two on the CI runner on 2026-10-04 (`docs/test/README.md`, "Thresholds and
calibration" of the soak test). The perf lane (#549, #555) measures the
scenarios of the table below; the `perf` job, which `ci-ok` needs, runs those of its
default set. `test/t/cases/agent_proxy.rb` checks the recipes that work with
today's build: a server rewrite handler that rejects an unknown key with a
JSON 401 before the upstream is contacted, an access handler that routes by
the `model` of the JSON body and replaces the client's credential,
`limit_conn` per client key with a JSON 429, an upstream 529 passed to the
client unchanged, and a log handler that reads `$upstream_status`.

**Measured baselines.** One run of `test/perf/perf.rb` on 2026-10-04
(`docs/test/README.md`, "Agent proxy scenarios in the comparison"): release
builds of `next` at f62880c with the harness of #554, nginx 1.31.6, Ubuntu
22.04 (gcc 11, valgrind 3.18.1) in a container on aarch64, `PERF_N=20000`.
Values are callgrind instructions (Ir) per request, in total and without the
GC. H is the `hello` scenario of the same run (`Nginx.rputs "hello"`), 11,856
Ir per request in total (11,158 without the GC); the H column divides the
total by 11,856.

| What is measured | Scenario or difference | Ir per request (without GC) | H |
|---|---|---|---|
| Proxying a 2 KB POST, no Ruby | `proxy_plain_2k` | 21,952 (21,952) | 1.85 |
| Proxying a 64 KB POST, no Ruby | `proxy_plain_64k` | 22,264 (22,264) | 1.88 |
| Relaying a stream of 55 events, no Ruby | `proxy_stream_plain_50` | 54,294 (54,294) | 4.58 |
| Relaying a stream of 1,005 events, no Ruby | `proxy_stream_plain_1000` | 432,228 (432,228) | 36.5 |
| One more relayed event, no Ruby | (`proxy_stream_plain_1000` - `proxy_stream_plain_50`) / 950 | 398 (398) per event | 0.034 |
| An authentication check: one server rewrite handler with two Hash lookups and three variable assignments | `auth` - `proxy_plain_2k` | 27,180 (25,025) | 2.3 |
| Routing by `model`: `JSON.parse` of a 2 KB body in an access handler, and `proxy_pass` with a variable | `route_json_2k` - `proxy_plain_2k` | 87,444 (84,294) | 7.4 |
| The same with a 64 KB body | `route_json_64k` - `proxy_plain_64k` | 1,581,578 (1,577,952) | 133 |
| One more Ruby call (`mruby_set_code`) | (`ruby_call_10` - `ruby_call_1`) / 9 | 3,349 (2,722) | 0.28 |

These baselines were measured with mruby 3.3 and before #572, which interns
ngx_mruby's fixed symbol names once per `mrb_state`. On 2026-10-14,
`test/perf/compare.sh` with the same settings measured `next` at bc2488a
(mruby 3.3 and #572) against the same tree with mruby 4.0.0 (#561): `auth` -
`proxy_plain_2k` is 21,934 Ir per request (19,766 without the GC) on 3.3
and 25,276 (23,305) on 4.0.0, and `route_json_2k` - `proxy_plain_2k` is
83,317 (80,059) and 85,228 (82,097). The remaining difference of 4.0.0 is in
mruby's method lookup on a miss, its lookup of constants and instance
variables, and its new argument count check; 4.1.0-rc2 has the same code
for all three.

What the measurements show:

- One Ruby call costs about 8 times what nginx spends to relay one more event
  (3,349 against 398 Ir). A Ruby call for every event would make the cost of
  a stream grow with its length, so the event filter below calls Ruby only
  for the events it lists.
- `JSON.parse` of the whole body costs about 24,100 Ir per KB without the GC
  (the 64 KB row minus the 2 KB row, over the 62 KB between them), while a
  Messages request can be 128 MB. Routing needs one field, so the JSON body
  read below returns one value, read in C.
- The authentication check in Ruby (2.3 H) costs more than proxying the 2 KB
  request without Ruby (1.85 H). It is the baseline for the Pillar B changes
  to the Ruby call and `Nginx::Var` paths, and for the dictionary operations
  that the check gains.
- The stream rows depend on how many relay calls nginx makes per request
  (4.97 and 38.43 in this run), which depends on when the bytes arrive. Null
  changes moved the agent proxy scenarios by at most 0.042% on aarch64 and
  by at most 0.39% between the base and the head of one run on the CI runner
  (x86_64), below the 3% of `WARN`.

The features, in the order of section 6 (step 4 is Pillar B, step 7 the
agent proxy, step 9 the capabilities that item 20 of section 7 adds before
v3.0.0):

| Feature | What it adds for the proxy | Pillar | Impact | Step |
|---|---|---|---|---|
| Log handlers before `access_log`: ngx_mruby's log-phase handlers run before nginx's log module (done by [#770](https://github.com/matsumotory/ngx_mruby/pull/770), which puts them at the front of the log phase in `ngx_http_mruby_handler_init`; before it they were appended after it), and an exception in a log handler does not change the status that `access_log` and later log-phase handlers see. serves: [`mcp-trajectory-logging`](edge-control.md#mcp-trajectory-logging), [`log-handler-telemetry`](edge-control.md#log-handler-telemetry). | The cost, the tokens and the estimate for a cut stream that the log handler computes reach the access log line of the same request. | B | behavior (`access_log` and later log-phase handlers see what the mruby log handlers set) | 4 |
| Variable declaration (optional): `mruby_variable $name [value];` declares a variable that Ruby may assign, without a `set` that runs. serves: [`mcp-burst-control`](edge-control.md#mcp-burst-control), [`mcp-trajectory-logging`](edge-control.md#mcp-trajectory-logging), [`log-handler-telemetry`](edge-control.md#log-handler-telemetry). | A server rewrite handler sets the variables of `proxy_set_header` and `access_log` without a declaration-only `location`: a server-level `set` runs after the handler in the same phase and would overwrite its values. | B (with the `Nginx::Var` row) | additive | 4 |
| Shared dictionary (the Pillar C row, done by [#898](https://github.com/matsumotory/ngx_mruby/pull/898)): `mruby_shared_dict NAME SIZE [evict];` and `Nginx::SharedDict[name]` with `get`, `set` with a TTL, an atomic `incr` with a TTL and an option not to create a missing key, `delete`, `keys(prefix)`, and an entry count for the soak test. serves: [`mcp-burst-control`](edge-control.md#mcp-burst-control), [`mcp-tool-profiles`](edge-control.md#mcp-tool-profiles), [`mcp-progressive-retrieval`](edge-control.md#mcp-progressive-retrieval), [`llm-api-fallback`](edge-control.md#llm-api-fallback), [`ai-crawler-and-bot-control`](edge-control.md#ai-crawler-and-bot-control). | Token and money counters per key and period, a cooldown per provider credential after a 429, and counters per key and model for a metrics endpoint, shared by the workers of one host. A zone with the same name and size survives a reload. | C | additive | 7a |
| JSON body read (done by [#930](https://github.com/matsumotory/ngx_mruby/pull/930), designed in [json-body-read.md](archive/json-body-read.md)): `Nginx::Request#body_json(path)` returns one value of the JSON request body, read in C from memory or from nginx's temporary file, without a Ruby String of the whole body. If the top-level key that the path starts with appears more than once, `body_json` raises an error instead of choosing one of the values, and the handler rejects the request with 400: receivers disagree on repeated names, and many keep only the last pair (RFC 8259, section 4), so a read that kept the first `model` could approve one model while the upstream serves another. To find a repeat, the read goes on to the end of the top-level object. serves: [`mcp-tool-authorization`](edge-control.md#mcp-tool-authorization), [`semantic-cache`](edge-control.md#semantic-cache). | Routing by `model` at a cost that does not grow like `JSON.parse` (above), up to the 128 MB of the Messages API, which is above the 10 MiB limit of a Ruby String in the default build (`MRB_STR_LENGTH_MAX` in `build_config.rb`). | C | additive | 7b |
| SSE event filter (done by [#931](https://github.com/matsumotory/ngx_mruby/pull/931), designed in [sse-event-filter.md](archive/sse-event-filter.md), except two parts that stay here as remaining work: the C-side measures of named JSON fields and the count of the characters of text deltas; section 7 of the design says why. Also open: each read and assignment of `Nginx::Var` takes memory from the request pool, so code that uses it for every listed event makes the memory of one response grow with its number of listed events; the directive reference tells users to assign once per response, and a change of `Nginx::Var` comes in a PR of its own): `mruby_output_event_filter` (file and `_code`) with a list of event names, C-side measures of named JSON fields and a size limit per event; `Nginx::Filter::Event` with `#name`, `#data` and `#json(path)`. ngx_mruby frames the stream in C by the HTML Standard's event stream rules and runs Ruby once per complete listed event, which Ruby reads. The filter only reads (section 7, item 13): every byte of the stream, the listed events included, goes on to the client unchanged as it arrives. A listed event larger than the size limit (proposed default 1 MiB) is not given to Ruby; a variable names it for the access log, and its bytes go on unchanged. The terminal `response.*` events of the Responses API carry the whole `Response` object, so a Responses proxy sets the limit above the responses it expects. serves: [`log-handler-telemetry`](edge-control.md#log-handler-telemetry). | Usage from `message_start` and `message_delta` (Messages) and from the terminal `response.*` events (Responses) with a fixed number of Ruby calls per request; counts of events and of the characters of text deltas, to estimate the output of a cut stream; variables for `access_log` without Ruby: the event count, the last event name, and the time to the first event from the start of the upstream attempt that served it. Today `mruby_output_body_filter` reads only a response of known length, as one buffer, and passes a stream on unread (`src/http/ngx_http_mruby_module.c:1826-1838`). | C, on the filter typing and merge of Pillar B | additive | 7b |
| Upstream peer hook (done by [#899](https://github.com/matsumotory/ngx_mruby/pull/899), designed in [upstream-peer-hook.md](archive/upstream-peer-hook.md)): ngx_mruby wraps the peer functions (`init`, `get`, `free` and the others) of every `upstream {}` block and of the addresses that directives such as `proxy_pass` name, outside the keepalive module, only when a directive of the `http {}` block uses the hook (the first-byte deadline, later the balancer API), as the Pillar B row registers phase handlers only where a directive exists. For a location without such a directive, the wrapper calls nginx's functions and does nothing else. serves: [`llm-api-fallback`](edge-control.md#llm-api-fallback). | The place, per request and per attempt, where the first-byte deadline and the balancer API attach. | C | none | 7c |
| First-byte deadline (done by [#899](https://github.com/matsumotory/ngx_mruby/pull/899)): `mruby_upstream_first_byte_timeout TIME;` per location, on the peer hook. `proxy_read_timeout` stays the idle timeout between reads, and `keepalive ... local` keeps matching connections to their location. serves: [`llm-api-fallback`](edge-control.md#llm-api-fallback). | A provider that accepts a request and sends no response header is given up after the deadline (nginx's usual upstream timeout: 504, or the next server when `proxy_next_upstream timeout` is set), while `proxy_read_timeout` stays above the 300 seconds without a byte that Claude Code allows a stream. | C | additive | 7c |
| Non-blocking socket API and Redis on it (the Pillar C rows). serves: [`mcp-trajectory-logging`](edge-control.md#mcp-trajectory-logging), [`ai-crawler-and-bot-control`](edge-control.md#ai-crawler-and-bot-control), [`semantic-cache`](edge-control.md#semantic-cache), [`log-handler-telemetry`](edge-control.md#log-handler-telemetry). | Budgets shared by several proxy hosts in an external store. A log handler cannot wait (`Nginx::Async` raises there since #551), so the charges are queued per worker and sent by a worker timer. | C | additive | 7d |
| Worker timers: a repeating timer per worker, stopped when the worker exits. serves: [`mcp-trajectory-logging`](edge-control.md#mcp-trajectory-logging), [`log-handler-telemetry`](edge-control.md#log-handler-telemetry). | Sends the queued charges, and refreshes the local copy of the shared budgets and the key and price tables without a reload. | C | additive | 7d |
| Reference agent proxy (done by [#933](https://github.com/matsumotory/ngx_mruby/pull/933), designed in [agent-proxy-example.md](archive/agent-proxy-example.md); Claude Code and Codex ran through it on 2026-12-07 against the version before [#945](https://github.com/matsumotory/ngx_mruby/pull/945), which fixed the two defects that the run found, and through the fixed version on 2026-12-08, see the last item of section 8): `examples/agent-proxy/` with `compose.yaml` and a README with the expected output, started in CI; `GET /v1/models` answered by a content handler from the client's model allowlist; a how-to page with trace export through `ngx_otel_module` by configuration; the client settings for Claude Code (`ANTHROPIC_BASE_URL`) and Codex (a custom provider). | The demonstration of the use case, and the configuration that the end-to-end perf and soak scenarios measure. | F | none | 7e |
| Ruby balancer API: `mruby_upstream_balancer` in `upstream {}`, on the peer hook, chooses the peer and rebuilds the request headers for each attempt. When it exists, the documentation of `Nginx::Upstream#server=` and `Nginx::Stream::Connection#upstream_server=` points at it for a script that chooses a server per request (the decision of 2026-10-30 in [the proposal on these setters](archive/upstream-server-setters.md#4-questions-for-the-owner-with-recommendations)). serves: [`llm-api-fallback`](edge-control.md#llm-api-fallback). | Another credential of the same provider on a retry inside one location. A fallback to another provider on 529 does not need it: 529 is not a `proxy_next_upstream` status, and `error_page 529 = @name` sends the request to a named location with its own credential, Host and SNI. | C | additive | after v3.0.0, unless the fallback through a named location fails its test (section 8) |
| `Nginx::Async::HTTP.sub_request` with a method, a body and headers (done, designed in [sub-request-options.md](archive/sub-request-options.md)): the handler calls an external HTTP API through a location whose `proxy_pass` names it, so that nginx's upstream module does TLS, keepalive and the timeouts, as OpenResty's `ngx.location.capture` does. serves: [`semantic-cache`](edge-control.md#semantic-cache), [`ai-crawler-and-bot-control`](edge-control.md#ai-crawler-and-bot-control). | Calls from a handler to a key service, a ledger, an external guardrail or a cache over HTTP, before the request goes upstream. | C | additive | 9b, before `v3.0.0-rc.5` |
| Event filter that changes events (done, designed in [sse-event-edit.md](archive/sse-event-edit.md)): the code of a listed event of an SSE stream replaces the event, removes it, or ends the stream after a last event that the code gives. A location asks for it with the parameter `change`; without it the filter only reads. serves: [`streamed-response-guardrails`](edge-control.md#streamed-response-guardrails). | A guardrail that checks each listed event and replaces, removes or ends what it refuses. The reference proxy does not use it and forwards every event unchanged (item 13 of section 7). | C, on the SSE event filter | additive | 9c, before `v3.0.0-rc.5` |
| Signature verification API (done, designed in [signature-verification.md](archive/signature-verification.md)): Ruby methods over the OpenSSL that nginx links, which verify a JWT (JWS), an Ed25519 signature and an HTTP Message Signature of RFC 9421, with keys from a file or from the issuer's URL. serves: [`mcp-tool-authorization`](edge-control.md#mcp-tool-authorization), [`ai-crawler-and-bot-control`](edge-control.md#ai-crawler-and-bot-control). | The validation of a client's JWT in the handler, without `auth_request` to another service, and the verification of agents that sign their requests (the Web Bot Auth drafts build on RFC 9421). | C | additive | 9d, before `v3.0.0-rc.5` |
| Several `sub_request` calls at once. serves: [`semantic-cache`](edge-control.md#semantic-cache). | A lookup in several services before the request goes upstream, without waiting for one after the other. | C | additive | after v3.0.0 |

The proxy also needs four existing Pillar B rows: the execution-context type
(a per-request store across phases, and variable assignment from a filter),
a Ruby-built body with any status (the JSON error bodies of 401, 403 and
429), the exact-match `Headers#delete`, and the typing and merge of filter
handler pointers (event filter settings at server level reach the named
location of a fallback). All four are done on `next`: #826 and #832, #779
and #783, #855, and #835.

### Wider AI edge uses (direction, 2026-11-01)

The [edge-control proposal](edge-control.md) extends the thin nginx/Ruby boundary
into MCP authorization, client profiles, recovery guidance, bounded document
retrieval and interaction observation, alongside LLM fallback, bot traffic policy
and external semantic-cache hooks. These are planned uses, not completed APIs or
a promise that every recipe ships in v3.0. The proposal maps them onto the existing
Pillar B/C/F work, with privacy, replay, tenant and protocol acceptance tests.
The gateway does not take over the user's AI orchestration or the backend's domain
semantics. The public [guide](../guides/edge-control.md) is the entry for readers.
[The ledger of these uses](edge-control.md#use-cases-and-the-features-they-need)
lists, for each use, the features it needs and its status; the `serves:` notes
on the rows of Pillars B and C and of the agent proxy name the uses that each row serves.

## 5. v2 policy

- Scope: security fixes from the advisory, nginx version tracking in CI and
  `nginx_version`, build fixes (#519, #526, `/opt/homebrew`), test.sh
  version-gating fix (#529), CI on PRs (#530), mirror (#532). No API or
  directive changes. mruby stays 3.3.0; evaluate backporting the mruby CVE
  fixes after checking each commit against 3.3.0.
- `mruby-redis`: v2.7.0 users have `Redis` in the default build. Recommended:
  restore it in v2.7.1 with `hiredis` pinned to a release tag, or state the
  removal in the release notes as a breaking change. Decided: see section 7,
  item 5.
- `auto-ssl`: document that the ACMEv1 path no longer works; keep the
  dehydrated hook path.
- Support period: recommended until twelve months after v3.0.0, revisited
  when Debian trixie's nginx 1.26 leaves support. Decided: see section 7,
  item 11.
- Released since this plan: v2.7.1 (2026-10-19) and v2.7.2 (2026-10-29). The next
  v2 release is v2.7.3 (the pull requests to `master` that need an entry create
  its release notes).

## 6. Order of work (decided 2026-10-03; the priority paragraph and steps 2, 4, 7 and 8 amended 2026-10-04)

Priority: stability, performance and current dependencies come before new
capabilities. The evidence in 2.5 shows that users are blocked by builds
breaking on new nginx and OS releases, by builds that are not reproducible,
and by behaviour under long-running load, not by missing features. New
capabilities (Pillar C) are taken up where users ask for them and where the
agent proxy, the v3 use case (section 7, item 12), needs them; the
Redis connection pool (#428, #505) is the one item with a demonstrated
demand from users.

1. **Finish the infrastructure PRs** (#529 to #532) and the v2.7.1 security
   release through the private fork. Done: #529 to #532 were merged on
   2026-10-03, and v2.7.1 was released on 2026-10-19.
2. **Safety net first** (Pillar E, parts of G): harness rewrite, ASan+UBSan
   gate, valgrind exit code, GC root test hooks, tests for untested
   directives and methods, pinned gems, nginx-tests recorded. Nothing in the
   core is refactored before this exists; otherwise v3 cannot show it keeps
   v2 behaviour. The harness of the agent proxy (#554: the mock LLM
   upstream, the `agent_*` soak scenarios, the agent proxy scenarios of the
   perf lane, `test/t/cases/agent_proxy.rb`) is part of it.
3. **Runtime** (Pillar A): mruby 4.1, NDK, OpenSSL 3.5/4.x, nginx floor,
   `build_config.rb` rewrite, build each bundled gem on mruby 4.
4. **Core stability** (Pillar B): execution context, finalization, fiber
   lifecycle, common layer, headers and variables. Decided on 2026-10-29
   (item 15 of section 7): the two Pillar B rows of the agent proxy, log handlers before `access_log`
   (impact behavior) and the variable declaration (additive), so that this
   behavior change comes in alpha.1 with the other behavior changes of
   Pillar B. Tag `v3.0.0-alpha.1` when the v2 suite passes under the new
   core with sanitizers clean. The design of the fiber lifecycle, of how a
   request or a session ends after a handler waited, and of the fiber part
   of the common layer is proposed in
   [core-stabilization.md](archive/core-stabilization.md), implemented on
   `next` by #712, #714, #715, #720, #722, #727, #728 and #735 (2026-11-02)
   and described in
   [docs/DEVELOPMENT.md](../DEVELOPMENT.md#how-a-handler-waits-the-record-of-its-fiber).
   Done: the rest of the step was designed in
   [core-alpha1.md](archive/core-alpha1.md) and merged by #770 to #855,
   #862 checked the release notes and the performance before the tag, and
   `v3.0.0-alpha.1` was tagged on 2026-11-25 as a pre-release. The part of
   the Pillar B row on headers that this step left, `Content-Length` set
   through `headers_out` and its relation to the output of `Nginx.rputs`
   (the decision of 2026-11-17 in "Decisions" of `docs/HANDOFF.md`), was
   designed in [content-length.md](archive/content-length.md) and
   implemented by #874 (2026-11-26).
5. **Distribution** (Pillar D): `.so` per nginx version, images, releases
   with attestations. Designed in [distribution.md](archive/distribution.md)
   (decisions of 2026-12-03 and 2026-12-04). Done on `next` by #926: the
   images on GHCR and the source tarball of each v3 release, first
   published by the first pre-release after `v3.0.0-alpha.5`. The daily
   rebuild workflow on `master` (section 12 of that file) is merged by #927,
   and Immutable Releases was turned on on 2026-12-06, before that release.
   That release, `v3.0.0-beta.1` (2026-12-07), carries the tarball and
   published the first images; the GHCR package was public from them, since
   it takes the visibility of the repository, so nothing is left of this
   step.
6. **Docs, site, examples, video** (Pillar F) in parallel from step 4.
   Tag `v3.0.0-beta.1` when the migration guide and examples exist.
   `v3.0.0-beta.1` was published as a pre-release on 2026-12-07, at
   `30a43c357`, the merge of the check before the tag (#935). The site
   proceeded in the steps of section 6 of the site proposal (adopted on
   2026-10-15), which did not wait for step 4 of this plan; every step is
   done, the proposal is archived as `archive/site.md`, and
   `site/README.md` describes the site.
7. **Agent proxy** (section 4, "Agent proxy: the v3 use case"), after the
   safety net (step 2). By the priority above, it does not delay steps 4, 5
   and 6. Decided on 2026-10-29 (item 15 of section 7): parts (a) and (c)
   start after the safety net, beside step 4 and not after step 3, and they
   do not hold back step 4 or `v3.0.0-alpha.1`. Its parts and what each waits for
   (from the dependencies in section 4; the waits of (a) and (c) were decided
   on 2026-10-29, item 15 of section 7, and the order of the parts on
   2026-12-03, item 16):
   (a) the shared dictionary, after the safety net of step 2, beside step 4
   (done by [#898](https://github.com/matsumotory/ngx_mruby/pull/898));
   (b) the SSE event filter and the JSON body read, after step 4 (the JSON
   body read done by [#930](https://github.com/matsumotory/ngx_mruby/pull/930),
   the SSE event filter by [#931](https://github.com/matsumotory/ngx_mruby/pull/931)
   without the C-side measures and the count of text-delta characters);
   (c) the upstream peer hook and the first-byte deadline, after the safety
   net of step 2, beside step 4
   (done by [#899](https://github.com/matsumotory/ngx_mruby/pull/899));
   (d) the non-blocking socket API with worker timers, Redis on it (the
   Redis pool of #428 and #505, first among the Pillar C rows in the order
   of 2026-10-03), and budgets shared across hosts, after the fiber
   lifecycle of step 4;
   (e) the reference proxy and its how-to, on the parts that exist
   (done by [#933](https://github.com/matsumotory/ngx_mruby/pull/933)).
   Decided on 2026-12-03 (item 16 of section 7): (b) is the next part to
   start, since step 4, which it waits for, is done in `v3.0.0-alpha.1`;
   (e) is built on (a), (b) and (c); `v3.0.0-rc.1` waits for (a), (b), (c)
   and the reference proxy built on them; and (d) does not hold back rc.1
   or v3.0.0. The design of the socket API is still to be evaluated (the
   Pillar C row), and until (d) lands the reference proxy keeps its
   budgets in the shared dictionary of one host.
   Each feature lands with its perf and soak scenarios (section 8).
8. **Capabilities on demand** (Pillar C, the rows that step 7 does not
   schedule): SSL repositioning, read-only TLS facts and stream phases only
   when asked. `v3.0.0-rc.1` when the site and the examples are complete
   (section 7, item 17, decided on 2026-12-07): the v3 development banner
   (done by #970), the observability and certificate-lookup guides (done
   by #965 and #962), an empty `NOTES_ONLY` of the Japanese line check
   (done by #970), the examples check on Docker Desktop for Mac (done by
   #961), and the run of Claude Code and Codex against the reference agent
   proxy, which is among those examples (on parts (a) to (c) of step 7;
   done with #945). Every condition was met, and `v3.0.0-rc.1` was
   published as a pre-release on 2026-12-10, at `23c19fb0e`, the merge of
   the check of "Before the tag" in `docs/releases/README.md` (#978).
9. **AI gateway capabilities before v3.0.0** (item 20 of section
   7, decided on 2026-12-20 and amended on 2026-12-21). They are implemented one after another, in
   this order, each with its tests, its guide in English and in Japanese
   and the performance comparison of `AGENTS.md`:
   (a) the MCP gateway parts, `Nginx::MCP` ([mcp-gateway.md](archive/mcp-gateway.md)),
   in `v3.0.0-rc.4`: first part A, for operators who run their own MCP service (on `next`
   since #1034, [the guide](../guides/mcp-gateway.md)), then part B, for
   operators who put nginx in front of MCP servers that others run (on
   `next` since #1038, [the guide](../guides/mcp-tool-authorization.md));
   (b) `Nginx::Async::HTTP.sub_request` with a method, a body and headers
   ([sub-request-options.md](archive/sub-request-options.md); on `next`,
   [the guide](../guides/http-api.md));
   (c) the event filter that changes events
   ([sse-event-edit.md](archive/sse-event-edit.md); on `next`,
   [the guide](../guides/event-guardrail.md));
   (d) the signature verification API
   ([signature-verification.md](archive/signature-verification.md); on
   `next`), in three parts: `Nginx::Signature::Keys` and
   `Nginx::Signature::JWT`, with keys from a file;
   `Nginx::Signature::RemoteKeys`, with the keys of an issuer fetched
   from its URL ([the guide](../guides/verify-tokens.md)), with which the
   sample of the MCP guide verifies the client's token; and
   `Nginx::Signature::HTTPMessage` and `Nginx::Signature::WebBotAuth`, for
   signed requests (RFC 9421;
   [the guide](../guides/signed-agents.md)).
   Their rows are in section 4, "Agent proxy: the v3 use case", except
   (a), whose design is in its proposal, as are those of (b) and (c). `v3.0.0-rc.5` is tagged when the
   four are on `next`. When v3.0.0 follows is decided at that time (item 19).

<a id="7-decisions-made-by-the-owner-on-2026-10-03-2026-10-04-and-2026-10-15"></a>

## 7. Decisions and rationale

Items 1 to 11 were adopted on 2026-10-03, items 12 and 13 on 2026-10-04,
and item 14 on 2026-10-15. The amendments to items 1 and 6 and the
decisions in item 15 were adopted on 2026-10-29. Item 16 was adopted on
2026-12-03. Item 17 and the amendment of item 3 were adopted on
2026-12-07. Item 18 was adopted on 2026-12-08. Item 13 was amended on
2026-12-09 to include the Gemini API, with the paragraph "Protocol scope"
of section 4. Item 19 was adopted on 2026-12-11. Item 20 and the
amendment of the last bullet of item 19 were adopted on 2026-12-20, and
the amendment of the last but one bullet of item 20 on 2026-12-21.

1. mruby target for v3: **4.1.0** (4.1.0-rc2, which contains the
   #7032 fix, until released), not 4.0.0, because 4.1 fixes GC registration counting that the
   async design depends on and adds core regexp/env/process.
   The intermediate step adopted on 2026-10-04 (#561) was: `next` bundles
   mruby 4.0.0 first and moves to 4.1.0 when 4.1.0 is tagged, with Prism
   vendored as a subset, mruby-encoding left out of the default build with a
   documented opt-in, and mruby-onig-regexp kept for 3.0. The target of v3
   stays 4.1.0. The amendment of 2026-10-29 changes the intermediate
   version: `next` bundles mruby 4.1.0-rc2 now, in one pull request, and
   moves to 4.1.0 in
   a small subtree pull request when 4.1.0 is tagged; it no longer waits for
   the tag. Carried out for 4.1.0-rc2 in #678, which keeps
   mruby-onig-regexp, iij/mruby-env and iij/mruby-process (their
   replacement is the Pillar A row), and for 4.1.0 (tagged 2026-12-02) in
   #917. `next` then moved to 4.1.1, the security release of 4.1
   (published 2026-12-09 UTC; item 19), in #988, which keeps the same
   gems. The build of mruby 4.1 needs Ruby 3.0 or later.
2. nginx floor for v3: **1.30 stable and 1.31 mainline**, raised every
   April. Distro users on 1.26/1.24 stay on v2. Carried out in #789.
3. OpenSSL: **3.0 or later required, 3.5 LTS tested and recommended, the
   newest 4.x release tested (4.1.1 now)**, 1.1.1 dropped. Amended on
   2026-12-07; the text of 2026-10-03
   made 3.5 the baseline and dropped 3.0 as well. Rationale: requiring 3.5
   would mean that a system whose OpenSSL is of the 3.0 series builds
   ngx_mruby only with an OpenSSL built from source, and the soak and
   perf jobs run on the OpenSSL 3.0.2 of their runner. CI builds 3.5
   from source in the `build` matrix and adds a cell for the newest
   release of 4.x, because a user who builds with OpenSSL 4 takes it and
   the support of 4.0 ends on 2027-05-14 (3.4); decided on 2026-12-07,
   when it replaced a cell for 4.0. #958 adds that cell, which builds
   4.1.1, to the full `build` matrix.
4. Default artifact: **dynamic module**; static build documented, not
   released as a binary.
5. `mruby-redis` in 2.7.1: **restore with pinned `hiredis`**. Carried out
   in 2.7.2 (#604); 2.7.1 shipped without mruby-redis.
6. `auto-ssl`: **remove from the default build in v3**; replace with
   nginx-acme plus store-lookup examples; document breakage in v2. On
   2026-10-29 the removal scope was extended: `mrbgems/auto-ssl`
   is removed from `next` (3.0.0), with its entry under "Behavior changes:
   read before upgrading" in the 3.0.0 release notes and in the migration
   guide; 2.x keeps it. The replacement by nginx-acme examples is not part
   of this amendment. The reason: `auto-ssl` depends on
   `pyama86/mruby-polarssl` (through `pyama86/mruby-acme-client`, which pins
   its branch `disable-base64`, last changed in May 2020), which is not the
   owner's gem, has had no commit on its default branch since March 2017 and
   does not build on mruby 4, and the ACMEv1
   protocol that its ACME client speaks was turned off at Let's Encrypt in
   2021. This follows the policy of 2026-10-29 in AGENTS.md ("Other
   repositories"): a library that a gem uses having stopped
   being updated is the reason to drop it.
7. `mruby_stream`: **keep in v3** and ask users in a GitHub Discussion
   before investing in new stream features.
8. Behavior changes in v3 (exceptions outside phase, 500 after `rputs`
   exception, `Headers#delete` exact match, empty 200 allowed, body with any
   status): **accept all**, each listed in the migration guide.
9. Documentation language: **English primary, Japanese translation**.
10. Video tooling: **Remotion** if produced as an individual OSS activity;
    confirm whether a Company License applies before production.
11. v2 support period: **twelve months after v3.0.0**.
12. Use case of v3.0: **the agent proxy is scheduled work**, and this public
    plan says so (section 4, "Agent proxy: the v3.0 use case"; section 6,
    step 7): a complex proxy for LLM agents, written in Ruby on ngx_mruby
    with good performance. Its features are no longer capabilities "only
    when asked".
    It is made of the decisions that 3.5 gives ngx_mruby (authentication,
    routing, rate limits, observability), taken per request in front of
    long streamed responses, and the perf and soak lanes on `next` already
    measure its baselines (#554).
13. Protocol scope of the agent proxy: **pass-through of the Anthropic
    Messages API, the OpenAI Responses API and, since 2026-12-09, the Gemini
    API** (`generateContent` and `streamGenerateContent` of the Gemini
    Developer API), including their streamed (SSE) responses. The proxy
    reads requests and the events of a stream that it lists. It changes only
    what belongs to the gateway: the credential, `Host` and SNI of the
    upstream it chooses, and its own responses (errors and `GET
    /v1/models`). It forwards the `anthropic-*` request headers, the request
    body fields and every event unchanged. An upstream error that it passes
    to the client keeps its body unchanged; on a 529, it may instead send
    the request to the fallback location of another provider (section 8). It
    does not reimplement the APIs. The first two are the APIs that Claude
    Code sends to a gateway and that Codex speaks (section 4), and Claude
    Code's gateway guide asks a gateway to pass the headers, body fields,
    events and error bodies through unchanged. Pass-through keeps
    ngx_mruby's part to decisions on requests and events, and leaves the
    semantics of the APIs to their providers.
    The API key track of the agent kit (`docs/proposals/agent-kit.md`)
    relays the Gemini API for Antigravity CLI. The Gemini API was added to
    this scope on 2026-12-09, after a session checked that the CLI
    in API key mode sends `POST
    <base>/v1beta/models/<model>:streamGenerateContent?alt=sse` to a local
    `http://127.0.0.1` base URL with the key in `X-Goog-Api-Key`, and that
    every event of the uncompressed stream carries `usageMetadata`. The
    track therefore has the shape of those of Claude Code and Codex, and
    reads the usage with the SSE event filter, with nothing added to
    ngx_mruby (the decision is in "Decisions" of `docs/HANDOFF.md`).

14. Frame of handler code (#502), decided on 2026-10-15: **keep the
    top-level frame**. Handler code keeps running as the top-level code of
    its fiber, with `self` as `main`. A `return` inside a block or a `for`
    body of handler code ends the code since mruby 4.0.0 (#561), so no
    change of the frame is needed for #502. A method frame would make
    `nginx -t` refuse handler code that assigns a constant or defines a
    class, and a lambda frame would either change nothing that a script can
    observe or add a frame, a backtrace line and 1,075 to 1,941 instructions
    to every run of handler code; none of them would change what handler
    code shares between requests
    ([the proposal for the frame of handler code](archive/handler-code-frame.md)).
    With the decision: on `next`, a regression test and the entry in the
    release notes of 3.0.0 (#584); on `master`, a note in
    `docs/class_and_method/README.md` on how to write such a handler in 2.x
    (#586). Both are merged, and #502 is closed.

15. Decisions of 2026-10-29; the amendments of items 1 and 6 are in those
    items.
    - The two agent proxy rows of step 4 of section 6 (mruby log handlers
      run before nginx's `access_log`, a behavior change of 3.0.0, and the
      directive `mruby_variable $name [value];`) are part of step 4 and ship
      in `v3.0.0-alpha.1`, among the behavior changes of item 8.
    - Parts (a) and (c) of step 7 (`mruby_shared_dict NAME SIZE;` with
      `Nginx::SharedDict[name]`, and the upstream peer hook with
      `mruby_upstream_first_byte_timeout TIME;`) start after the safety net
      of step 2 is merged, beside the core stabilization of step 4, not
      after step 3.
    - The rewrite of how resumed handlers end (the resume of a handler after
      `Nginx::Async::HTTP.sub_request` from its own request) lands on
      `next`, in the core stabilization of 3.0.0; `master` (2.x) gets only
      the minimal fix for `Nginx::Async.sleep` in a content handler, which
      ends the request without a response. This amends the decision of
      2026-10-04 to put the rewrite into `master` after 2.7.1.
    - 2.x (the next release, 2.7.3) gets the fix for an output body filter
      that ends with an empty body, the same change as #574 on `next`: the
      response is sent with its status and `Content-Length: 0` instead of
      nothing. The expectation in `test/t/cases/filter_connection.rb` on
      `master` changes accordingly: an empty String now sends an empty
      response instead of closing the connection without one.
    - In 3.0.0 the content handler of a subrequest that returns
      `Nginx::HTTP_OK` without output keeps answering 500, so that
      `auth_request` fails closed.
    - The body of the published GitHub release v2.7.2 gets the section
      "Behavior changes: read before upgrading" in English and then in
      Japanese, as the body of v2.7.1 has.
16. Order inside step 7 of section 6 and the condition of `v3.0.0-rc.1`
    for the agent proxy, decided on 2026-12-03.
    - Part (b), the SSE event filter and the JSON body read, is the next
      part to start. What it waits for, the core stabilization of step 4,
      is done in `v3.0.0-alpha.1`.
    - Part (e), the reference proxy and its how-to, is built on parts (a),
      (b) and (c).
    - `v3.0.0-rc.1` waits for parts (a), (b) and (c) and the reference
      proxy built on them. Part (d), the non-blocking socket API with
      worker timers, Redis on it and budgets shared across hosts, holds
      back neither `v3.0.0-rc.1` nor v3.0.0. Until (d) lands, the reference
      proxy keeps its budgets in the shared dictionary of one host.
    - Rationale: the wait of (b) is met, so nothing holds it back. The
      design of the socket API has not been evaluated yet; making (d) a
      condition of `v3.0.0-rc.1` would leave open when rc.1 can be tagged.
    - Not part of this decision: the condition of step 8 (`v3.0.0-rc.1`
      when the site and the examples are complete), decided on 2026-12-07
      in item 17, and the targets in section 8, which stay proposals.
17. What else `v3.0.0-rc.1` waits for, decided on 2026-12-07.
    - The site and the examples are complete: the banner of "Versions and languages" in
      `site/README.md` that says that 3.x is in development (done by #970);
      the observability guide (`ngx_otel_module`, done by #965) and the
      certificate-lookup guide (done by #962); an empty `NOTES_ONLY` in
      `site/scripts/check-japanese-lines.mjs` (done by #970);
      `examples/check_example.py` that does not stop on Docker Desktop for
      Mac (done by #961); and the run of Claude Code and Codex against the
      reference proxy below (done with #945). All of them are met.
    - The condition of item 16 holds: (a) by #898, (b) by #930 and #931,
      (c) by #899 and the reference proxy by #933.
    - The target of the Ruby share of the event filter (1 H, section 8) is
      not a condition. The check pull request of rc.1 measures the current
      values and records them; the C-side measures of named JSON fields
      (section 4) come after rc.1.
    - Before rc.1, a session runs Claude Code and Codex against the
      reference proxy. Before the run, it states the keys, the models, the
      number of requests and the estimated cost, and asks the owner for
      permission for that run, since the run calls billed model APIs. The
      run stays within the credits that the accounts include (the decision
      of 2026-12-07 in `docs/HANDOFF.md`). Both clients ran on 2026-12-07
      against the version before
      [#945](https://github.com/matsumotory/ngx_mruby/pull/945), which
      fixed the two defects that the run found. Both clients ran
      against the fixed version on 2026-12-08, with the owner's permission
      for that run, so this item is met.
    - Rationale: while the condition of step 8 was a proposal without a
      list, when rc.1 could be tagged stayed open, the problem that item
      16 avoided by not making (d) a condition. A list can be checked
      item by item, and a later decision can change it.

18. Direction of v3, decided on 2026-12-08: **specialize in the AI
    gateway layer** for applications that combine models, agents and MCP
    components. Its working hypothesis: HTTP forwarding becomes basic
    infrastructure, and more of the decisions that operators need move
    to the layer that connects those components. The model API relay in
    v3.0.0-beta.1 is the first implemented part of the direction. The
    wider uses, including MCP tool authorization, retain the status and
    evidence in the edge-control proposal. The gateway owns policy at
    the boundary. Application orchestration and domain decisions remain
    with the application and its services. This decision sets the
    direction of v3 and its public presentation. The order of work and
    release conditions remain as recorded in section 6 and items 16 and 17.
19. The stable v3.0.0 and the promotion of v3 to `master`, decided on
    2026-12-11. These answer the open questions of "Promoting v3 to
    master" in `docs/DEVELOPMENT.md` (its condition 4).
    - After the promotion, `next` stays the development branch of the
      next minor release (v3.1), with pre-release tags. `master` is then
      the released v3 line that users of the default branch build, as it
      is the released v2 line today.
    - nginx 1.31.11 and 1.30.9 and mruby 4.1.1, a security release of
      mruby, all released on 2026-12-09 (UTC), change the binary after
      `v3.0.0-rc.1`. They land on `next` first; then `v3.0.0-rc.2` is
      tagged, and v3.0.0 follows a release candidate without a reported
      defect that blocks the release. The fix of such a defect leads to a
      new release candidate. Reason: the updates reach users in a release
      candidate before the stable tag. No date and no period is set:
      when v3.0.0 is released is decided at that time, from the state of
      the last release candidate and the reports against it (amended on
      2026-12-27; before, it was to be out for two weeks).
    - The last v2 release on `master` (condition 3 of the promotion) is
      v2.8.0, or a later v2 release when one is tagged on `master` before
      step 1 of the promotion. v2.8.0 moves the bundled mruby of the v2
      line from 3.3.0 to 4.1.1 (decided on 2026-12-12): mruby 3.3.0 has
      published memory-safety defects, and mruby makes no maintenance
      releases of 3.x that would fix them. Like every release, it goes
      through the check of "Before the tag" and is tagged after the
      owner's go-ahead. v2.7.21, with the update to nginx 1.31.11 and
      1.30.9, and v2.7.22 came before it.
    - After the promotion, a fix that both lines need is merged into
      `master` first and backported to `v2.x` on a
      `backport/v2.x/<topic>` branch. Merging `v2.x` into `master` would
      also bring changes made only for v2.
    - The owner gives the go for the promotion and makes the repository
      settings of its steps 2 and 3 and the deployment branch rule of the
      Pages environment: they need admin rights, and a mistake there lets
      `v2.x` move to v3.
    - The capabilities that remain after rc.1, such as part (d) of step 7
      of section 6, are not conditions of v3.0.0 (item 16), except the four
      of item 20 (amended on 2026-12-20).
20. Four AI gateway capabilities before v3.0.0, decided on 2026-12-20.
    They are implemented on `next` one after another, in this order (step
    9 of section 6, with their rows in section 4):
    - (a) The MCP gateway parts: `Nginx::MCP`, a Ruby library bundled as
      an mrbgem of the default build of `next`, for MCP revision
      2026-07-28, built without new C on `Nginx::Request#body_json`, the
      body reader, `Nginx::Request#store`, the shared dictionary, the
      output of a handler with any status, log handlers before
      `access_log` and `mruby_upstream_first_byte_timeout`. It comes in two
      parts, in this order. Part A is for operators who run their own MCP
      service behind nginx: the check of a request (the headers against
      the body and the version, -32020 and -32022), a limit per principal
      and tool with 429 and the `RateLimit` headers, the detection of
      repeated calls without keeping the values of the arguments, a cache
      of the answers of `server/discover` and `tools/list` that follows
      their `ttlMs` and `cacheScope`, a record without the values of the
      arguments, and JSON-RPC errors with `Retry-After` when the service
      is slow or down. Part B is for operators who put nginx in front of
      MCP servers that others run: the refusals with 401, 403 and 404, the
      authorization of a tool per tenant, the pinning of the answer of
      `tools/list`, and the replacement of the client's token toward the
      backend with the protected resource metadata.
      [mcp-gateway.md](archive/mcp-gateway.md) has the form and the scope of both.
    - (b) `Nginx::Async::HTTP.sub_request` with a method, a body and
      headers. The handler calls an external HTTP API through a location
      whose `proxy_pass` names it, so that nginx's upstream module does
      TLS, keepalive and the timeouts, as OpenResty's
      `ngx.location.capture` does. Its row in section 4 was planned for
      after v3.0.0; calling several at once stays there.
      [sub-request-options.md](archive/sub-request-options.md) has the form
      and the reasons.
    - (c) The event filter that changes events: the code of a listed SSE
      event can replace the event, remove it, or end the stream after a
      last event. This answers the question that the amendment of
      2026-10-04 left open, whether Ruby may change the events of a
      stream: yes, before v3.0.0. The reference agent proxy keeps
      forwarding every event unchanged, as item 13 and Claude Code's
      gateway guide ask, so the filter changes events only where the
      configuration asks for it. Changing the request body stays out of
      the scope. [sse-event-edit.md](archive/sse-event-edit.md) has the
      form and the reasons.
    - (d) An API that verifies signatures with the OpenSSL that nginx
      links: a JWT (JWS), an Ed25519 signature and an HTTP Message
      Signature of RFC 9421.
    - `v3.0.0-rc.5` is tagged when the four are on `next` (amended on
      2026-12-21; before, `v3.0.0-rc.4` was to have the four).
      `v3.0.0-rc.4` was published before that, with (a) and the other
      changes since `v3.0.0-rc.3`, so that users can try them while (b)
      to (d) are built. v3.0.0 follows rc.5, or a later release
      candidate, without a defect that blocks the release, the condition
      of item 19: (b) to (d) change the binary, and each such change
      reaches users in a release candidate first.
    - Rationale, from a survey of primary sources on 2026-12-20 (section 9):
      - Most model API and MCP gateways offer external guardrails, a
        semantic cache and the validation of tokens. Each needs a call
        from the gateway to another service with a request body, or the
        verification of a signature. On `next` at that date, Ruby called
        another service only through `sub_request`, a GET with query arguments to a
        location, and a token is validated only by another service through
        `auth_request`; no bundled gem verifies a JWT in Ruby. A call from
        Ruby with a method, a body and headers, and the verification of a
        signature in Ruby, are what these features miss.
      - The body filters of OpenResty (`body_filter_by_lua`), njs
        (`js_body_filter`), Envoy (the Lua filter's `bodyChunks()`) and
        Pingora (`response_body_filter`) give a script the chunks of the
        body as they arrive, not SSE events; Kong and APISIX frame the
        events in their own Lua code. The event filter of `next` frames
        the events in C, so Ruby can change whole events without framing
        them itself.
      - Pinning the answer of `tools/list` and refusing a tool whose
        definition changed is not a standard feature in the documentation
        of the MCP gateway products surveyed (agentgateway, Microsoft
        mcp-gateway, IBM ContextForge, Kong AI MCP Proxy, Cloudflare MCP
        Server Portals, Agent Router, Traefik Hub); Zuplo writes that its
        MCP gateway does not do it today.
      - v2 does not get these capabilities: the v2 line takes no new
        features (section 5), and (a) and (c) build on the request body
        read, the body reader, the event filter and the request store,
        which are only on `next`.

## 8. Verification before implementation

- Read nginx 1.31.x source for: phase handler return value semantics
  (`NGX_OK` vs `NGX_DECLINED` in rewrite/access), the type of
  `headers_out.status`, `ngx_list_push` capacity rules, `ngx_parse_url`
  allocation, stream phase return values, `ngx_http_core_run_phases` after
  async resume.
- Build each bundled and third-party gem on mruby 4.0.0 and 4.1.0-rc2.
- Confirm HTTP/3 and ECH paths call the SSL handshake handler; confirm the
  `cert_cb` conflict with variable `ssl_certificate`.
- Measure worker RSS and config-load time on mruby 3.3.0 versus 4.1.
- Run the v2 suite under ASan and UBSan before and after each Pillar B
  change, and record the result in the PR.
- Agent proxy (section 4, "Agent proxy: the v3 use case"). What shows that
  the use case works and performs:
  - Each feature of step 7 lands with scenarios of its own in the perf lane
    and the soak lane, beside the agent proxy scenarios that exist (`proxy_*`,
    `auth`, `route_json_*`, `ruby_call_*` in the perf lane; `agent_stream`,
    `agent_client_abort`, `agent_upstream_reset` in the soak lane).
  - The number of Ruby calls per request does not depend on the length of
    the stream: the perf lane counts the entry function of the event filter,
    and the count per request is the same at 50 and at 1,000 events.
  - The upstream peer hook adds nothing to a location that does not use it:
    in the PR that adds the hook, `proxy_plain_*` and `proxy_stream_plain_*`
    are measured with the hook installed by another location of the same
    configuration and show no `WARN` against the base.
  - Ir targets, proposed from the baselines of section 4 and checked when
    each scenario is added:
    - The JSON body read: a target per KB, set from a prototype measurement
      and compared with the about 24,100 Ir per KB of `JSON.parse` (section
      4), in two sets of scenarios at 2 KB, 64 KB, 512 KB and 4 MB: one with
      `model` as the first key of the body, as in the bodies that
      `MockLLM.request_body` builds (`test/soak/mock_llm.rb`), and one with
      `model` after `messages`. The read goes on to the end of the top-level
      object to find a repeated key (section 4), so its cost grows with the
      body wherever `model` is. A read that stopped at the first `model`
      could meet 0.5 H at 4 MB, about 0.0014 Ir per byte, but it would miss
      a repeated key, so the target does not assume an early stop.
    - The C-side scan of the event filter: a target per byte of the stream,
      stated with the scanning method it assumes and set from a prototype
      measurement. A share of nginx's relay cost per event does not work as
      the target: 10% of the 398 Ir of section 4 is about 40 Ir per event,
      about 0.33 Ir per byte of the mock's default `content_block_delta`
      event (121 bytes), which would also have to cover the C-side measures
      and the count of text-delta characters, and the 398 Ir depend on when
      the bytes arrive (section 4). Measured with the event filter
      ([#931](https://github.com/matsumotory/ngx_mruby/pull/931), section 8
      of [sse-event-filter.md](archive/sse-event-filter.md)): 7.97 Ir per
      byte on the 50-delta stream and 7.63 on the 1000-delta stream, with
      field names read byte by byte and the values of lines searched 8
      bytes at a time for CR and LF, on aarch64 (a Linux container on an
      Apple CPU, gcc 11), and 8.78 Ir per byte on the 50-delta stream on
      the x86-64 runner of the `perf` job (run
      [47609912407](https://github.com/matsumotory/ngx_mruby/actions/runs/47609912407),
      gcc 11). The target is set for the runner of the `perf` job, whose
      numbers the PRs quote: at most 9 Ir per byte for streams of the
      mock's shape on that x86-64 runner, with the same scanning method.
      A faster scan (wider words or SIMD for the search of CR and LF) would
      change the method, so it is measured against this target as a change
      of its own. The C-side measures and the count of text-delta
      characters, which are not built yet, are measured against it when
      they come.
    - The Ruby share of the event filter: at most 1 H with two listed
      events, at both stream lengths. Measured with #931 after its review
      (aarch64 container): 39,689 Ir (3.3 H) at 50 deltas and 46,288
      (3.9 H) at 1000, without the GC, which misses the target. It is the
      two runs of Ruby (about 2,700 Ir each), the handler's Ruby and the
      JSON reader of `Nginx::Filter::Event#json`, most of whose cost is the
      read of each string. Reaching the target is open work: the C-side
      measures of the section 4 row, which count the named fields of the
      listed events in C and give them to `access_log` without Ruby, and a
      cheaper string read in the JSON reader, which alone does not reach
      1 H. The number of Ruby calls meets its condition: two runs per
      request at both lengths. This target is not a condition of
      `v3.0.0-rc.1` (section 7, item 17): the check pull request of rc.1
      measures the current values and records them. Measured for rc.1 on
      2026-12-10 on the tip of `next` (`70c821a6e`), in an `ubuntu:22.04`
      container on linux/arm64 (`PERF_N=20000` at 50 deltas, `PERF_N=4000`
      at 1000): 39,558 Ir (3.3 H) at 50 deltas and 46,005 (3.9 H) at
      1000, without the GC; with the `hello` of the 50-delta run (10,537
      Ir without the GC) as H, 3.8 H and 4.4 H. The target is still missed.
      `v3.0.0-beta.1`, measured in the same runs, had 39,459 and 46,092.
      Ruby still runs twice per request (`ruby_calls` 3.00; "SSE event
      filter scenarios in the comparison" in `docs/test/README.md` says
      why the count is not 2.00).
    - One dictionary operation: at most 0.1 H.

    The reference proxy end to end (2 KB body, 50-event stream) is recorded,
    and its target is set from the sum of its parts once they are measured.
    The first record is `reference_stream_50` of
    [#933](https://github.com/matsumotory/ngx_mruby/pull/933): 216,812 Ir per
    request without the GC and the missed constant lookups on 2026-12-06,
    162,747 (13.7 H) above the same stream without Ruby
    ([agent-proxy-example.md](archive/agent-proxy-example.md), section 8).
    After that, the relative gate of the lane (`WARN` from 3%, `FAIL` from
    5% between base and head) guards them.
  - The Responses API: the mock answers `POST /v1/responses` as well
    (`test/soak/mock_llm.rb`, "Mock LLM upstream" in `docs/test/README.md`),
    with a stream that ends with `response.completed`,
    `response.incomplete` or `response.failed`, chosen per request. The perf
    lane, the soak lane and the functional tests get Responses scenarios
    beside the Messages ones: a stream relayed without Ruby, a stream through
    the event filter, and a terminal event larger than the filter's size
    limit, which reaches the client unchanged while the access log names it.
    The first is in place: `responses_stream_plain_50` and `_1000` in the
    perf lane, `agent_responses_stream` (through the access handler of
    `/v1/route`) in the soak lane, and the recipes of
    `test/t/cases/agent_proxy.rb` on `/v1/responses`, with a stream for each
    terminal event compared byte for byte. The other two came with the event
    filter ([#931](https://github.com/matsumotory/ngx_mruby/pull/931)):
    `responses_event_filter_50` in the perf lane, `agent_event_filter` and
    `agent_event_oversize` in the soak lane, and the Responses streams and
    the terminal event above `max_size` of `test/t/cases/event_filter.rb`.
  - Recorded, not gated: throughput and p50 and p99 latency of the stream
    and end-to-end scenarios with `oha` or `h2load`; the time to the first
    event that the proxy adds (the client's first event through nginx minus
    the mock's write time); VmRSS per open stream, and per 1,000 events of
    one long stream.
  - Functional tests with the mock (`test/t/cases/agent_proxy.rb`): the
    request body arrives byte for byte (compared by hash); unknown
    `anthropic-beta` values arrive unchanged; `ping` events and every other
    event arrive in order through `message_stop`; a stream through the event
    filter arrives byte for byte, compared with the stream that
    `MockLLM.stream_body` computes for the same request; an upstream error
    body arrives unmodified; `retry-after` is in integer seconds;
    `GET /v1/models?limit=1000` answers without a redirect and lists only
    the key's models; a 529 goes through `error_page 529 = @name` to the
    other provider with its own credential, Host and SNI, and its usage is
    charged there; the first-byte deadline answers 504 for an upstream that
    accepts and never answers, does not cut a stream that pauses longer
    than the deadline between events, and leaves `keepalive ... local`
    reusing connections.
  - Several workers: N concurrent `incr` calls from 4 workers end at N. This
    needs the Pillar E harness with `master_process on`, because the perf
    lane runs `master_process off` and the soak test samples one worker.
  - The reference proxy (`examples/agent-proxy/`) starts in CI and answers
    the requests of its README; Claude Code and Codex are run against it
    before the documentation names them as supported clients. The first part
    is in place ([#933](https://github.com/matsumotory/ngx_mruby/pull/933)):
    the job `example (agent-proxy)` of `examples.yml`, and
    `test/t/cases/agent_reference.rb`, which runs the files of the example
    with two workers. Both clients ran through it on 2026-12-07, against
    the Anthropic API and the OpenAI API, with the version before
    [#945](https://github.com/matsumotory/ngx_mruby/pull/945). That run
    found that the example counted no tokens of prompt caching and read no
    events of a compressed stream; #945 fixed both. Both clients ran
    against the fixed version on 2026-12-08, with the owner's permission
    for that run (section 7, item 17): every stream was read and charged,
    and the prompt-cache tokens were charged as the clients' own records
    show them; the cache reads of the Responses API, which no real client
    showed in that run, are checked with the mock.

## 9. Sources

- nginx: https://nginx.org/en/download.html, https://nginx.org/en/CHANGES,
  https://nginx.org/en/docs/quic.html,
  https://nginx.org/en/docs/http/ngx_http_ssl_module.html,
  https://nginx.org/en/docs/http/ngx_http_acme_module.html,
  https://nginx.org/en/docs/njs/engine.html,
  https://github.com/nginx/nginx/blob/master/src/core/ngx_module.c,
  https://github.com/nginx/nginx-acme, https://github.com/nginx/docker-nginx,
  https://github.com/nginx/nginx-tests, https://github.com/nginx/ci-self-hosted,
  https://blog.nginx.org/blog/quickjs-engine-support-for-njs
- Usage: https://w3techs.com/technologies/overview/web_server,
  https://w3techs.com/technologies/segmentation/tld-jp-/web_server,
  https://www.netcraft.com/blog/july-2026-web-server-survey,
  https://kubernetes.io/blog/2025/11/11/ingress-nginx-retirement/,
  https://www.kubernetes.io/blog/2026/01/29/ingress-nginx-statement/,
  https://www.cncf.io/blog/2026/04/02/ingress-nginx-retirement-experience-from-end-users/,
  https://blog.cloudflare.com/20-percent-internet-upgrade/
- mruby: https://mruby.org/downloads/, https://github.com/mruby/mruby/tags,
  https://github.com/mruby/mruby/blob/master/NEWS.md,
  https://github.com/mruby/mruby/blob/master/doc/mruby4.0.md,
  https://github.com/mruby/mruby/blob/master/doc/mruby3.4.md,
  https://github.com/mruby/mruby/issues/7032
- TLS: https://openssl-library.org/policies/releasestrat/index.html,
  https://openssl-library.org/news/openssl-3.5-notes/index.html,
  https://github.com/cabforum/servercert/blob/main/docs/BR.md,
  https://letsencrypt.org/2025/12/02/from-90-to-45,
  https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability
- Scripting: https://blog.openresty.com/en/openresty-ann-1.31.1.1/,
  https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/advanced/dynamic_modules,
  https://developer.konghq.com/gateway/breaking-changes/,
  https://www.haproxy.com/blog/announcing-haproxy-3-4
- Docs and video: https://starlight.astro.build/guides/i18n/,
  https://docusaurus.io/blog/releases/3.10, https://diataxis.fr/,
  https://mruby.org/docs/api/, https://github.com/docker/awesome-compose,
  https://www.remotion.dev/docs/ai/skills, https://www.remotion.pro/license
- Agent proxy (fetched 2026-10-04):
  https://code.claude.com/docs/en/llm-gateway-protocol,
  https://code.claude.com/docs/en/network-config,
  https://code.claude.com/docs/en/errors,
  https://platform.claude.com/docs/en/api/errors,
  https://platform.claude.com/docs/en/build-with-claude/streaming,
  https://github.com/openai/codex/blob/main/codex-rs/model-provider-info/src/lib.rs,
  https://github.com/openai/openai-openapi (`openapi.yaml`),
  https://html.spec.whatwg.org/multipage/server-sent-events.html,
  https://www.rfc-editor.org/rfc/rfc8259 (section 4),
  https://github.com/nginx/nginx/blob/release-1.31.6/src/http/ngx_http_upstream.c
- AI gateway capabilities of item 20 (read 2026-12-20):
  https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http,
  https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization,
  https://modelcontextprotocol.io/specification/2026-07-28/server/tools,
  https://modelcontextprotocol.io/specification/2026-07-28/schema,
  https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching,
  https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/
  (-12 of 2026-11-20),
  https://developer.konghq.com/plugins/ai-mcp-oauth2/ (introspection or
  JWKS), https://developer.konghq.com/ai-gateway/policies/ai-semantic-cache/,
  https://docs.litellm.ai/docs/proxy/guardrails/quick_start,
  https://zuplo.com/blog/remote-mcp-server-rug-pull (2026-06-16),
  and the MCP gateway products named in item 20:
  https://agentgateway.dev/docs/standalone/latest/mcp/mcp-authz/,
  https://github.com/microsoft/mcp-gateway,
  https://github.com/IBM/mcp-context-forge,
  https://developer.konghq.com/plugins/ai-mcp-proxy/,
  https://developers.cloudflare.com/cloudflare-one/access-controls/ai-controls/mcp-portals/,
  https://theagentrouter.ai/docs/capabilities/mcp/,
  https://doc.traefik.io/traefik-hub/mcp-gateway/mcp,
  https://github.com/openresty/lua-nginx-module/blob/master/README.markdown
  (`body_filter_by_lua_block`, `ngx.location.capture`),
  https://nginx.org/en/docs/http/ngx_http_js_module.html (`js_body_filter`),
  https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/lua_filter
  (`bodyChunks()`),
  https://github.com/cloudflare/pingora/blob/main/pingora-proxy/src/proxy_trait.rs
  (`response_body_filter`),
  https://github.com/Kong/kong/blob/master/kong/llm/drivers/shared.lua
  (`frame_to_events`),
  https://github.com/apache/apisix/blob/master/apisix/plugins/ai-transport/sse.lua,
  https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/
  (-01 of 2026-10-29, built on RFC 9421, with Ed25519 keys in its
  examples)
- Process: https://github.com/google/oss-fuzz/tree/master/projects/mruby,
  https://google.github.io/clusterfuzzlite/,
  https://docs.github.com/en/actions/concepts/security/artifact-attestations,
  https://github.com/orgs/community/discussions/178351,
  https://github.com/mruby/mruby/blob/master/lib/mruby/build/load_gems.rb,
  https://www.debian.org/doc/debian-policy/ch-source.html,
  https://bencher.dev/docs/explanation/thresholds/,
  https://github.com/hatoo/oha/releases

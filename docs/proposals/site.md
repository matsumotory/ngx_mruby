# Proposal: the ngx.mruby.org site and the documentation it is built from

Status: decided on 2026-10-15 (section 7); the visual choices of step 2
(2026-10-19) were replaced by the rebrand of 2026-12-08, whose rules are
in `site/DESIGN.md` (section 4). The decisions of 2026-12-08 on the site as the
site of a middleware OSS, and the handover of the site, are in the archived
[site-middleware-oss.md](archive/site-middleware-oss.md). The current homepage
direction below records the later adopted decisions. Steps 1 and 2 of
section 6 are implemented (#591, #607), and step 3 (#617): the owner
approved the definition and the first diagram on 2026-10-29 with two small
fixes (section 7). Step 4 is implemented (#618 to #623).
The certificate lookup guide of 3.2 is added by #962, with a sample whose
case connects with `openssl s_client`, and the observability guide of 3.2
by #965, with a sample whose case builds `ngx_otel_module` and runs only
in the runs of CI with every cell (`ci: full-matrix` of 3.5).
Step 5, the Japanese pages, is merged (#705, #703; the handoff page stays
in English with a notice), and the site is built with Astro alone,
without Starlight, since #713 (5.4, decided on 2026-11-01, section 7).
The two site conditions of `v3.0.0-rc.1` (item 17 of section 7 of the v3
plan) are done by [#970](https://github.com/matsumotory/ngx_mruby/pull/970):
every v3 page carries the development banner of 3.4 until the stable
`v3.0.0` tag exists, and `NOTES_ONLY` of
`site/scripts/check-japanese-lines.mjs` is empty, so the release notes of
2.7.1 to 2.7.4 and 3.0.0 under `/ja/` pass the same line checks as every
other Japanese page. #970 rewrote the Japanese headings of v2.7.1, v2.7.4
and v3.0.0 for those checks, and
[#969](https://github.com/matsumotory/ngx_mruby/pull/969) makes the same
change to `docs/releases/v2.7.1.ja.md` and `docs/releases/v2.7.4.ja.md` on
`master`: the two files are the same bytes on both branches, so a later
change to their wording goes into both, and the merge of `master` into
`next` brings no difference in them. The run of Claude Code and Codex of
step 8 was done on 2026-12-08 with the version of #945. #970 also
generates `llms.txt` and `llms-full.txt` (2026-12-09) from the canonical
Markdown pipeline for both versions and
languages, with development and unreleased-note status.

The [current homepage direction](#homepage-direction-adopted-on-2026-12-08)
records the later decision on the AI gateway and the site rebuild. It
governs the home page where the dated iterations below or the middleware
handover in [#954](https://github.com/matsumotory/ngx_mruby/pull/954)
describe an earlier direction, a different hero or an open design question.

Evidence: the site map and writing plan of 3.2 and 3.3, and 3.5, section
4, section 6 and section 7 rest on `next` at 73fc9098f and on the source of
the owner's three sites (4.1), read on 2026-10-15. The rest rests on
`next` at ec227408d, `master` at 1ea47b0a6 (b3df70fb6 for the promotion
text that step 7 updates) and `gh-pages` at 59c923a, on the live site and
the repository's GitHub settings read on 2026-10-04, and on primary sources
on design, standards and tools (appendix D, with the date each was read).

On 2026-10-04 it was decided to rebuild the introduction site at
https://ngx.mruby.org, unchanged since 2020, as part of the
documentation work of the v3 plan
([Pillar F](./v3-plan.md#pillar-f-documentation-site-examples-video)), with
a design tuned to look slightly cyber and to lean towards open source
software and technology, with the design quality of the owner's other sites
as the bar, and to reorganize the documentation. This document says
how. The decisions of 2026-10-15 (section 7) set, among others, that
the design starts from the owner's corporate site and product landing page,
with the owner's profile site as a third reference, and is tuned towards
cyber in colors and atmosphere (section 4), and that the site carries many
diagrams and samples, especially for v3 (3.5). Section 6 says what each step
produces and what the owner reviews.

The source and the design documents of the owner's three sites are in
private repositories. This document takes values and rules from them,
describes each source by its role ("the corporate site's token file"), and
names no path in those repositories (4.1). Rules from their design
documents are marked "owner's practice". Values marked "chosen here" are
choices of this proposal, with no source that fixes them; 4.12 records
those that the owner settled on the specimens of step 2.

## 1. Purpose and readers

The site has three jobs:

1. Say on the first screen what ngx_mruby is, who it is for and how to
   start. The home pages of nginx.org, njs, mruby.org, OpenResty, Caddy,
   Envoy and Traefik each answer at least two of these questions
   (appendix A); the current site and `README.md` answer none in plain
   words.
2. Take a reader from nothing to nginx running a Ruby handler, on current
   nginx and mruby, in minutes.
3. Hold the guides, reference and explanations for v2 and v3, in English
   and Japanese, rendered from the Markdown in this repository so that the
   site and GitHub show the same text.

| Reader | Arrives with | Needs first |
|---|---|---|
| nginx operators | a production nginx and a decision to add: access control, routing, a rate limit, a certificate lookup | an install path for their nginx version, the directive reference, what runs per request and its cost |
| Ruby developers | Ruby, often without nginx internals | what mruby is next to CRuby, how long Ruby state lives across requests, the Ruby API, examples that run |
| people building LLM agent infrastructure | a gateway to put in front of Claude Code, Codex or a provider API | what Ruby decides and what nginx relays, the protocol scope, the measured cost per request, a reference proxy that runs |

English is primary and Japanese is a translation (decision 9 in
[v3-plan section 7](./v3-plan.md#7-decisions-made-by-the-owner-on-2026-10-03-2026-10-04-and-2026-10-15)).
Japanese readers exist (two of the three external articles in
[docs/use_case](../use_case/README.md) are in Japanese), yet on `next` at
ec227408d, before this proposal, no Markdown file outside the vendored trees
contained a kana or kanji character.

## 2. What exists today

### 2.1 The site

- https://ngx.mruby.org serves `index.html` of `gh-pages` byte for byte
  (identical sha256 on 2026-10-04): one English page in the Cayman theme of
  GitHub's former automatic page generator. Its content last changed in
  2016; #478 (2020-09-22) only moved five links.
- It says "Supported nginx 1.4/1.6/1.8./1.9.\*", shows a 2014 benchmark and
  badges for wercker (its host fails with a TLS error) and Travis CI
  ("unknown"; CI is on GitHub Actions). It mentions nothing written after
  2016: stream handlers, the SSL handshake handler, async, branches,
  releases, the security policy, an install command, Japanese.
- It loads Google Analytics `ga.js` with a Universal Analytics property;
  Google stopped processing hits of such properties on 2023-07-01.
- 44 of the branch's 51 files are leftovers of a theme used before 2015
  that `index.html` does not load: 32 fonts, 7 images and 2 scripts
  (720,564 bytes together) and 3 stylesheets (24,355 bytes). `params.json`
  is the input of GitHub's former page generator. The branch also holds
  `googleba3435e4002729b6.html`, a Google site verification file added on
  2014-03-08 (03a65ee4e).
- Pages settings: `build_type: legacy` from `gh-pages`,
  `cname: ngx.mruby.org`, `https_enforced: false` (`http://` answers 200
  without a redirect), no custom 404 page. The wiki has one page; GitHub
  Discussions are off.

### 2.2 The documentation

Appendix E lists the files. What the site work has to fix, not only render:

1. **Repeated blocks.** `README.md`, `docs/README.md` and the site page each
   carry the same bullets, samples, benchmark, abstract and license, with
   three different headlines and two statements of the supported nginx
   versions.
2. **A wrong statement.** The abstract in `README.md` says the server process
   frees the global variables table; [v3-plan 2.1](./v3-plan.md#21-code)
   says only `mrb->exc` is cleared and globals persist in a worker.
3. **Stale content.** The install page lists `mruby-redis` and
   `mruby-memcached` as default gems, which
   [build_config.rb](../../build_config.rb) comments out, and starts with a
   2019 Docker image that needs a Docker Hub account. A use case relies on
   `mruby_output_filter`, now a configuration error. One external article
   answers 404. [v3-plan 2.4](./v3-plan.md#24-documentation) lists more.
4. **Coverage.** The `ngx_command_t` tables in `src/` hold 42 directives:
   32 in `ngx_http_mruby_module.c`, 1 in `ngx_http_mruby_upstream.h` and 9
   in `ngx_stream_mruby_module.c`. 13 of them have no section heading in
   [docs/directives](../directives/README.md): `mruby_cache` and
   `mruby_server_context_handler_code` (listed under a TODO),
   `mruby_output_filter` and `mruby_output_filter_code` (configuration
   errors since their removal), and the nine stream directives. Six of the
   13 appear nowhere in that file: the two `mruby_output_filter` directives,
   `mruby_stream_init`, `mruby_stream_init_worker`,
   `mruby_stream_exit_worker` and `mruby_stream_server_context_code`. A few
   Ruby methods are undocumented, such as `Nginx::Utils.escape`.
5. **Reach.** `README.md` and the site link to `tree/master/docs`, so the
   pages that exist only on `next` (soak test, perf comparison, mock LLM
   upstream, v3 plan) are reachable from neither.
6. **Missing.** A plain definition, a quick start on current versions, how
   long Ruby state lives, the agent proxy for users, diagrams and samples
   that tests pin, release notes on `next` (they reached `master` with #564),
   a CONTRIBUTING file, Japanese text. No file has front matter.

## 3. Information architecture

### 3.1 Principles

- **One source per fact.** Markdown under `docs/` (English) and `docs/ja/`
  (Japanese) is the source; the site renders it and GitHub shows the same
  files. `README.md` keeps the definition, the branch table and links into
  the site.
- **Four kinds of page**, as Pillar F proposes after Diátaxis: Start
  (tutorial), Guides (how-to), Reference and Concepts (explanation). Section
  names on comparable sites vary more than
  [v3-plan 3.6](./v3-plan.md#36-documentation-examples-video) suggests: only
  nginx.org has a section named How-To (appendix A).
- **Version and language** appear in the URL and the header of every page.
- Pages with three or more second-level headings get an on-page table of
  contents (U.S. Web Design System, in-page navigation).

### 3.2 Site map

Japanese pages have the same paths under `/ja/`. The header has six links:
Docs, Agent proxy, Releases, Security, Contributing, GitHub.
`docs/proposals/` stays on GitHub only.

| Path | One line | Built from | New writing |
|---|---|---|---|
| `/` | what it is, who it is for, one example with its real output, three ways in | `README.md`; the example from a test that CI runs (3.3, item 8, which no page shows now) | the definition (3.3); the example's test |
| `/start/` | run nginx with a Ruby handler in Docker, then change it | install 5-A to 5-C | `compose.yaml` and the walk-through |
| `/guides/install/` | images and packages once Pillar D ships them, dynamic module, build from source | [docs/install](../install/README.md) | tested versions table |
| `/guides/<task>/` | one task per page: access control, routing, rate limit, observability with `ngx_otel_module`, certificate lookup, TCP and UDP | [docs/use_case](../use_case/README.md), `test/conf/` | rate limit, observability, certificate lookup; a sample per page and per use case (3.5) |
| `/guides/agent-proxy/` | what Ruby decides and what nginx relays for LLM agent traffic | [v3-plan section 4](./v3-plan.md#agent-proxy-the-v3-use-case), [mock LLM upstream](../test/README.md#mock-llm-upstream) | the page with three v3 diagrams and today's recipes as samples (3.5); the how-to once `examples/agent-proxy/` exists |
| `/reference/directives/` | syntax, context, phase and version per directive | [docs/directives](../directives/README.md); later generated from `ngx_command_t` | missing and stream directives |
| `/reference/ruby/` | classes and methods | [docs/class_and_method](../class_and_method/README.md); later YARD | missing methods |
| `/reference/build/` | configure options, default gems, tested nginx, mruby and OpenSSL | docs/install, `build_config.rb`, [test.yml](../../.github/workflows/test.yml) | one version table; the build layout diagram (3.5) |
| `/concepts/` | the mruby VM per configuration and what lives across requests, phases and filters, async, the trust boundary | [v3-plan 2.1, 3.1](./v3-plan.md#21-code) | all pages; four diagrams (3.5) |
| `/releases/` | changes per release, behavior changes first; branches; support periods | `docs/releases/` (#564), [Branch strategy](../../README.md#branch-strategy) | the page; the v3 migration guide |
| `/security/` | private reporting, supported versions, trust boundary, advisories | [SECURITY.md](../../SECURITY.md), [Pillar G](./v3-plan.md#pillar-g-process) | the trust boundary |
| `/contributing/` | proposing a change, PR template, tests, agents and people, where to ask | [AGENTS.md](../../AGENTS.md), [PR template](../../.github/PULL_REQUEST_TEMPLATE.md), docs/test | `CONTRIBUTING.md` |
| `/v2/…` | the v2 pages, changed only by fixes | `docs/` on `master` (on `v2.x` after the promotion, 5.2) | a banner |

### 3.3 The writing that the site added

Each item of this list was missing when the proposal was written. Items 1
to 7 exist now, in the files that each item names; item 8 is no longer
shown.

1. **The definition**, a draft for the owner to edit (now the section
   "What it is" of `README.md`):

   > ngx_mruby lets you write the decisions of an nginx server in Ruby. You
   > reference a Ruby script from nginx.conf, and nginx runs it with an
   > embedded mruby VM at the point you choose: when a request arrives, to
   > compute a variable, before access is granted, to produce the response,
   > to change headers and body, during the TLS handshake, or for a TCP or
   > UDP session. nginx keeps doing the network I/O, and no application
   > server runs beside it. ngx_mruby builds as a static or dynamic module
   > of unmodified nginx.

2. **Getting started**: a `compose.yaml` that builds nginx with ngx_mruby,
   with the expected output in its README (Pillar F). Until Pillar D
   publishes images, the first run compiles nginx and mruby, and the page
   says how long that takes. Written: `examples/start/README.md` (`/start/`),
   which still builds from source; the images of Pillar D exist since
   #926, and "Installing the image" of `docs/install/README.md` describes
   them.
3. **Agent proxy**: what Ruby decides per request and what nginx relays, the
   protocol scope of decision 13, and the perf lane's instructions per
   request with their date. Claude Code and Codex are named as supported
   clients only after both have run against the reference proxy
   ([v3-plan section 8](./v3-plan.md#8-verification-before-implementation)).
   Written: `docs/guides/agent-proxy.md`.
4. **Releases**: the rule of #564 (each release file starts with the
   behavior changes), the branch table, and v2 support for twelve months
   after v3.0.0 (decision 11). Written: `docs/releases/README.md` and
   "Supported versions" of `SECURITY.md`.
5. **Security**: `SECURITY.md` plus the trust boundary of Pillar G: ngx_mruby
   executes code written by the operator, and injecting code for tenants is
   out of scope. Written: `SECURITY.md` and
   `docs/security/trust-boundary.md`.
6. **Contributing**: a root `CONTRIBUTING.md`, where GitHub's community
   profile looks for it, pointing to `AGENTS.md`, the PR template and the
   test documentation. Written: `CONTRIBUTING.md`.
7. **Concepts**: one `mrb_state` per `http {}` block, with globals and
   constants that persist in a worker, and the diagrams of 3.5. Written:
   `docs/concepts/` (lifetimes, request phases, filters, async).
8. **The home page example**: a test of its own, written the way
   [docs/test](../test/README.md#add-a-test-as-a-fragment-and-a-case-file)
   describes: a `server {}` in `test/conf/conf.d/` on a port of its own,
   its Ruby script in `test/html/`, and a case in `test/t/cases/` that
   compares the whole response body, and the headers the page shows, with a
   file of expected output next to the script. The generator copies the
   configuration, the script and that file into the home page, so the page
   shows what `test.sh` checks, with the date of the last commit to those
   files. No page shows this example now: #668 (2026-10-30) put a sample
   of the agent proxy in its place, and since #960 the home page shows
   its capabilities, one quick start and the documentation, and no sample;
   the nginx and Ruby examples are excerpts with links to their sources
   and tests in `docs/guides/proxy-examples.md`. The test
   (`test/t/cases/home_example.rb`, `test/conf/conf.d/70-home-example.conf`)
   still runs as a test of a content handler.

### 3.4 Versions and languages

- v3 at unprefixed paths, v2 under `/v2/`: Pillar F's "stable URL" with
  "no live version switcher". The footer links each page's version to the
  other version's index (4.10).
- Until v3.0.0, every v3 page carries a banner: v3 is in development, the
  current release is v2, its documentation is under `/v2/`; and every v2
  page carries one that names v2 the current release and links to the
  v3 documentation (step 6). Then the v2 banner gives the end of v2
  support instead, and the v3 pages carry none.
- A v3 page of the release notes (`/releases/vX.Y.Z/` and
  `/ja/releases/vX.Y.Z/`) of a version that the git tags do not have says
  that the version is not released yet (`data-banner="unreleased"`), so
  that a reader does not take it for a release. It links to the
  GitHub release of the newest stable release, because the notes of that
  release may not be on `next` yet, and, when the version has a
  pre-release, to that of the newest one. A version without a tag below a
  tagged stable release of the same X.Y stops the build, because the tags
  are incomplete. The versions come from the tags at build time (`site/scripts/lib/release-notes.mjs`, with the
  functions of `release-state.mjs`), so the run of `site.yml` after the
  release removes the banner. The v2 banner already names the unreleased
  versions.
  The v3 development notice appears first, followed by the unreleased-note
  notice in the same neutral area with a small gap. They describe different
  things: the documentation line and the individual release. A front-matter
  notice also follows the line notice when no unreleased-note notice replaces
  it. Neither notice can suppress the development status. `check-v2.mjs`
  checks every built v3 HTML page, including home, fallback and 404 pages,
  for the localized notice, its stable documentation link and its order.
- Items added or changed in v3 say "New in v3" or "Changed in v3", as
  nginx.org and njs mark the version that introduced each directive.
- Japanese pages live under `/ja/`, from `docs/ja/<path>.md`. An
  untranslated page shows the English text with the site’s fallback notice.
- `<html lang>` on every page, `lang="en"` on English passages in Japanese
  pages (WCAG 3.1.1, 3.1.2), and `hreflang` links to the page itself and
  the other language with absolute URLs, English as `x-default` (Google
  Search Central). Search keeps one index per version and language.
- Japanese copy has no space typed between Japanese and Latin characters;
  `text-autospace` in the site stylesheet adds the gap. No em dashes or emoji; parentheses only for identifiers and
  first uses of abbreviations (owner's practice).

### 3.5 Diagrams and samples

The site carries many diagrams and
samples (decided on 2026-10-15), especially for the content towards v3. This section plans them:
which diagrams, the tool, the samples, and how both are kept true.

#### Diagrams

Each diagram names the source it describes, at `next` 73fc9098f
(2026-10-15) unless a later commit is given.

| Diagram | What it shows | Source it describes | Page |
|---|---|---|---|
| Request phases | nginx's HTTP phases in order; in which of them ngx_mruby runs a handler from a file and an inline one (post-read, server rewrite, rewrite, access, content, log); `mruby_set` inside the rewrite module's script; where the header and body filters and the SSL handshake handler come; the directive for each; and, for TCP and UDP, the one stream handler | `src/http/ngx_http_mruby_module.c` lines 635 to 718 (`ngx_http_mruby_handler_init`), 1453 to 1525 (`mruby_set` through `ndk_set_var`), 428 (the certificate callback); `src/stream/ngx_stream_mruby_module.c` line 760 (`NGX_STREAM_ACCESS_PHASE`); the `ngx_http_phases` list of nginx 1.31.6 | Concepts: phases |
| Filter chain | ngx_mruby's header filter and body filter in nginx's two filter chains, after nginx's not-modified header filter and its range and copy body filters and before the filters of nginx's other modules; what each receives; that the body filter reads a response of known length as one buffer and passes a response without `Content-Length` on unread | `src/http/ngx_http_mruby_module.c` lines 1666 to 1676, 1824 to 1844 | Concepts: phases; Reference: directives |
| Non-blocking wait | `Nginx::Async.sleep` in a handler: the handler's fiber yields, a timer goes into nginx's event loop, the worker serves other connections, and the timer's handler resumes the fiber | `src/http/ngx_http_mruby_async.c` lines 356 to 403 (`ngx_mrb_async_sleep`), 309 to 341 (`ngx_mrb_timer_handler`), 240 to 307 (`ngx_mrb_post_fiber`), 186 to 238 (`ngx_mrb_run_fiber`) | Concepts: async |
| One `mrb_state` per worker | the `mrb_state` that nginx opens for an `http {}` block while it reads the configuration; the copy that each worker has after the fork; `mruby_init_worker` and `mruby_exit_worker`; what persists in a worker between requests (globals, constants, methods, classes); that only `mrb->exc` is cleared; that workers share nothing in Ruby, except the shared dictionary of v3 (`mruby_shared_dict`, #898) | `src/http/ngx_http_mruby_module.c` lines 999 to 1023 (`mrb_open`), 724 to 727 (`ngx_mrb_state_clean`), 601 to 633 (worker start and exit) | Concepts: lifetimes |
| Build layout | `build_config.rb` and mruby's `rake` producing `libmruby.a`; `./configure` writing `config` and `Makefile` from `config.in` and `Makefile.in`; nginx's `--add-module` or `--add-dynamic-module` producing a static binary or one module file that holds `ngx_http_mruby_module`, `ngx_stream_mruby_module` and ngx_mruby's upstream keepalive module; where `ngx_devel_kit` comes in | `config.in` lines 1 to 81 (the dynamic and the static branch, and `have=NDK_SET_VAR` for `ngx_devel_kit`), `Makefile.in` lines 27 to 28, 103 (nginx's configure with `--add-module=$(NDK_ROOT)`) and 118, `configure.in` lines 190 to 194 (`NDK_ROOT`), `build.sh`, `build_config.rb` | Reference: build |
| Agent proxy: the request (v3) | a client request through the server rewrite handler (the client key; 401 with a JSON body before any upstream), the access handler (the `model` of the body, the allowlist and the budget; 403 and 429; the upstream and the provider credential), and `proxy_pass` with the `Host` and SNI of the chosen provider; on an upstream 529, `error_page 529 = @name` to the location of another provider | [v3-plan, "Agent proxy: the v3 use case"](./v3-plan.md#agent-proxy-the-v3-use-case); for what exists today, `test/conf/conf.d/60-agent-proxy.conf` and `test/t/cases/agent_proxy.rb` | Guides: agent proxy |
| Agent proxy: the streamed response (v3) | the provider's server-sent events relayed to the client byte for byte as they arrive; the event filter framing events in C and calling Ruby once per listed event; the usage read from `message_start` and `message_delta`, or from the terminal `response.*` event; the counters of the shared dictionary charged when the response ends or is cut; the log handlers before `access_log`; the first-byte deadline and `proxy_read_timeout` as the idle timeout | the same section of the plan, its feature rows 7a to 7c, of which 7a and 7c exist on `next` | Guides: agent proxy |
| Agent proxy: the endpoints (v3) | what the proxy answers itself (`GET /v1/models` from the client's allowlist; its own 401, 403, 429 and 504), what it passes through unchanged (`POST /v1/messages`, `POST /v1/responses`, their streams, upstream errors with their bodies), and that it refuses `Upgrade` | the same section of the plan, "Protocol scope" | Guides: agent proxy |

The three agent proxy diagrams show v3 features of which some are not merged
yet. Until v3.0.0 they carry the label "New in v3, in development" and sit under the banner of 3.4. Each element says whether it exists today
(the recipes of `test/t/cases/agent_proxy.rb`, or the case that the element
names) or which step of the plan adds it (7b to 7e), with the symbols of the
owner's practice (4.2): a filled circle for what exists, a dashed ring for a
later step, and a legend beside the diagram. No element is at the next step, so
none has the ring of that step. They describe the plan until the features
merge, and then the source lines.

**Tool: labels in HTML, lines and symbols in SVG, as the owner's sites draw
their figures.** Each diagram has two parts:

- The drawing, `site/src/diagrams/<name>.svg`: lines, boxes, arrows and
  symbols only, with classes that refer to the tokens and no `<text>`
  element. A diagram with a narrow arrangement may have a second drawing
  for it; without one, the narrow arrangement shows the labels alone.
- The labels: a fenced block with the language `diagram` in the Markdown of
  the page, which names the drawing on its first line and gives one label
  per line as `key: text`. The keys are fixed by the drawing.

The generator of 5.2 turns the block into an HTML `figure`. The figure
holds a grid with `role="img"` and an `aria-label` taken from the caption,
which holds the drawing, inlined and hidden from screen readers, and each
label as HTML text, placed over or beside the drawing by the grid; the
`figcaption` stays outside the element with `role="img"`, whose children
are presentational, so that screen readers read the source lines too
(step 3). The
three ways compared:

| | Labels in HTML, drawing in SVG | SVG with its own text | Mermaid |
|---|---|---|---|
| Reading without JavaScript (5.1) | yes: the generator writes HTML and inline SVG | yes | no, unless a browser runs in the build: `astro-mermaid` 2.1.0 does "client-side rendering", and `rehype-mermaid` 3.0.0 "uses Playwright" outside browsers |
| Colors from the tokens in both themes | yes: the classes refer to the tokens | yes, with the colors repeated inside each file for GitHub | no: Mermaid's theming engine "will only recognize hex colors", and `rehype-mermaid`'s inline SVG output does not support its `dark` option |
| A vertical arrangement below 640 px (4.9) | yes: the labels move with CSS over a second drawing | a second file per arrangement | no: one layout for every width |
| Size of the labels | the page's text, 14 px or more at every width, enlarged by 200% text (WCAG 1.4.4) | scales with the drawing, so it depends on the width | scales with the drawing |
| Japanese labels (Q2) | from the Japanese page itself | a second file per language | a second source per language |
| On GitHub | the block reads as a list of its labels; the drawing is not shown | shown as an image | rendered |

The site uses the first way. It is the owner's practice: the corporate
site's design document sets figure text in HTML and draws only lines and
symbols in SVG, the corporate site's diagram components and the landing
page's figure components contain no SVG `<text>` element, and the profile
site's charts are HTML and CSS (4.2). Its cost is a small layout per
diagram and arrangement, and that GitHub shows the label list instead of
the picture; the facts of each diagram are also in the text (below), so
`docs/` reads completely on GitHub. Mermaid becomes the tool if the
hand-drawn diagrams fall behind the code (the check below lists them).

**Japanese labels.** The diagram block of `docs/ja/<path>.md` gives the
Japanese text for the same keys, so the Japanese page takes its labels from
its own translation (Q2). The generator stops the build when the Japanese
block lacks a key of the English block or has one that the English block
does not have. Until a page is translated, the site's fallback route shows the
English page, labels included. Japanese labels wrap by phrase with `<wbr>`
and `keep-all`, as the corporate site's figure text does. Step 5 checks that every diagram on `/ja/` takes its labels from
`docs/ja/` and that no label overflows its place in the two patterns of
"Site design acceptance" (402 and 1440 px).

**Drawing rules**, after the owner's practice (4.2) and 4.11:

- Boxes and lines in `border-strong`, strokes of 1.5 to 2 px with round
  caps and `vector-effect: non-scaling-stroke`, so that lines keep their
  width when the drawing scales; labels in `text` or `text-muted`, never in
  a diagram color; the accent on at most two marks; no shadow, gradient or
  hover. Directive, function and file names are in the monospace face.
- A line joins two elements only where the diagram states a relation
  between them, such as an order or a flow. A diagram of kinds, such as
  the agent proxy endpoints, draws no line between its items, in either
  arrangement (chosen here, after the review of #622).
- Labels are short HTML text at 14 or 15 px (the caption and navigation
  sizes of 4.4), where the owner's figures go down to 13 px; details go
  into the text around the diagram.
- A diagram fits one screen at 402 by 664 and at 1440 by 900 px, so that the
  reader sees it whole, and takes a vertical arrangement below 640 px
  instead of scrolling sideways (4.9).
- Each diagram has a caption that says what it shows, and the facts it
  shows are also in the text or a table (WCAG 1.1.1). The figure's
  `aria-label` says what the diagram shows, and the drawing is hidden from
  screen readers, as on the corporate site.

**Keeping them true.** Under a diagram's caption, a note gives the source
it describes and when: a lead line with the commit and its date, then one
item per file with its lines, for example "`src/http/ngx_http_mruby_module.c`
lines 635 to 718", at the caption size of 14 px (step 3, the
review of 2026-10-29). A check reads these lines: it
fails when a named file or line range no longer exists, and lists in the
run summary every diagram whose lines changed since its commit
(`git log -L <start>,<end>:<file> <commit>..HEAD`). The session that
redraws or confirms such a diagram moves the commit and the date.

#### Samples

**How a sample is made.** A sample is a `server {}` fragment in
`test/conf/conf.d/`, its script in `test/html/`, and a case in
`test/t/cases/` that compares the whole response body and the headers that
the page shows, written as
[docs/test](../test/README.md#add-a-test-as-a-fragment-and-a-case-file)
describes. The generator copies the configuration, the script, the request
and the response that the case compares into the page, as it does for the
home page example (3.3, item 8), with a line that names the case and the
date of the last commit to those files. Nothing is copied by hand, and the
generator stops the build when a referenced file or case is missing.
`examples/<use>/` of Pillar F packages the same configuration and script
with a `compose.yaml` for readers who want to run them, and its CI job
compares the output with the same expected response.

A sample whose case needs a module that is not part of ngx_mruby, and that
CI therefore runs only in the runs that build every cell of the matrix,
says so with the line `ci: full-matrix` in its block: the line under the
sample then names those runs. The observability guide is the one such
sample ("OpenTelemetry" in [docs/test](../test/README.md#opentelemetry)).
The line under any other sample does not say when its case runs: the test
suite runs the case in every run of the suite, and CI runs the suite for a
change of the code or the tests and every night, not for a change of the
docs or the site alone ("Which jobs a run starts" in
[docs/test](../test/README.md#which-jobs-a-run-starts)).

**One sample per use case of [docs/use_case](../use_case/README.md):**

| Use case | Today | As a sample |
|---|---|---|
| Hello world | `mruby_content_handler` with `Nginx.echo` | a fragment and a case that compares the body |
| Reverse proxy | `mruby_set` picks a backend for `proxy_pass` at random | a fragment with two backends; the case checks that both answer |
| Change to maintenance mode with Redis | needs `mruby-redis`, which `build_config.rb` comments out | a sample when `mruby-redis` is back in the default build (the queue of [HANDOFF](../HANDOFF.md#queue)) and the test job runs a Redis server; until then, the page marks the example as untested |
| Markdown web page | needs `mruby-discount`, which `build_config.rb` comments out | a sample when a CI job builds that gem; until then, the page marks the example as untested |
| Output filter converting Markdown to HTML | relies on `mruby_output_filter`, a configuration error since its removal | rewritten with `mruby_output_body_filter`; its filter part becomes a sample on the default build, the Markdown part waits as the use case above |
| File based access list | `mruby_access_handler` reads a deny list | a fragment with a list file in `test/html/` and two locations; the cases expect 403 for a listed client and 200 for another |
| File server like Dropbox link | needs `mruby-redis` | as the maintenance mode use case |

**Guides.** Each `/guides/<task>/` page of 3.2 carries at least one sample
with its case. The fragments that already pin such behavior are reused
where they fit, for example `test/conf/conf.d/stream/40-stream.conf` for
TCP and UDP.

**v3 samples for the agent proxy.** The agent proxy page starts with the
recipes that `test/t/cases/agent_proxy.rb` checks today: the client key
checked in a server rewrite handler with a JSON 401, routing by the `model`
of the body and the credential replaced in an access handler, a 403 for a
model without an upstream, `limit_conn` per client key with a JSON 429, an
upstream 529 passed to the client, and a log handler that reads
`$upstream_status`. Those cases do not compare whole responses: the client
of the test, `test/t/cases/_agent_proxy_client.rb`, prints one summary line
per request, and the case compares that line. For the 401, the 429 and the
529 the line holds the status, the content type and the whole JSON body; for
routing, the status, the upstream port and the credential that reached the
upstream; for the 403, the status alone; and for the log handler, the fields
of the access log line. The page shows the configuration, the script and
these compared values, labeled as such, and no other part of a response.
Step 4 moves the expected values out of the case into files next to the
scripts, which the case reads and the generator copies, so that nothing on
the page is copied by hand. The samples of the planned features (`body_json`
and the event filter of step 7b, timers and Redis of 7d, the reference proxy of
7e) appear when the feature and its test merge; a page never shows a sample
of a feature that has not merged. The shared dictionary of 7a (#898) and the
first-byte deadline of 7c (#899) have their samples in the directive reference. Until v3.0.0, each v3 sample carries the
label "New in v3, in development".

## 4. Visual direction

[`site/DESIGN.md`](../../site/DESIGN.md) is the single source of the
design rules of the site since the rebrand (the decision of
2026-12-07 under "Decisions" in `docs/HANDOFF.md`): its colors, type,
layout, shapes, motion, components and the rules against generated-design
patterns, each with its source, and the checks that hold them. Its values
are those of `site/src/styles/tokens.css`, and
`site/scripts/check-design-md.mjs` fails when the two differ. The rules of
4.1 to 4.12 that still held after the rebrand moved there; the ones that
the rebrand replaced (palette A and the navy, copper and metallic look of
2026-10-29, Inter, the radii {0, 8, 12, 999} with code at 12 px, the ring
before each h2, links in the accent color, gradients and shadows on the
home pages) are gone. The git history of this file keeps their text.

Comments in `site/`, the other sections of this file and `AGENTS.md`
still cite the old numbers of this section. Read them as the sections of
`site/DESIGN.md` below:

| Cited as | Now in `site/DESIGN.md` |
|---|---|
| 4.1, 4.2 (the owner's sites and what the site inherits) | "Sources", and the rules themselves in the sections below |
| 4.3 (the tone), 4.11 (what is forbidden) | "Overview", "Elevation & Depth", "Do's and Don'ts" |
| 4.4 (type), 4.12 item 2 (Geist Mono) | "Typography" |
| 4.5 (spacing and radii), 4.12 item 3 | "Layout", "Shapes" |
| 4.6 (color), 4.7 (light and dark), 4.12 item 1 | "Colors" |
| 4.8 (motion) | "Motion" |
| 4.9 (narrow screens) | "Layout" (phones), "Typography" (Japanese text); its table sentence of 2026-10-31 is replaced by the table rule of "Do's and Don'ts" (a documentation table scrolls in its own box) |
| 4.10 (header, footer, language link, badges) | "Components" |
| 4.12 item 4 (how cyber: the means of 4.3) | "Overview" (tone) and "Elevation & Depth" |
| 4.12, closing rule (specimens and screenshots are not committed or attached) | "Checks" (screenshots) |

Open work on the design:

- Measure again with Schibsted Grotesk what was measured with Inter: the
  widths at which the section links of the header fit (76rem in English,
  88rem in Japanese) and the caps of the home heading (22.6 and 23.6 em).
  `check-styles.mjs` passes at 1440 and 402 px with the new face, so the
  values hold in the two measured patterns; their margins are not measured.
- The section on the AI gateway of the home page: ready to start, since the
  pull request on the run of real clients (#945) is merged ("Queue" in
  `docs/HANDOFF.md`).
- The indicator of where a documentation page works in the request (a
  phase indicator for pages of one phase), proposed in the rebrand survey
  and not built.

The dated subsections that follow record decisions on the content and
structure of the home pages and the documentation, which `site/DESIGN.md`
cites; where one of them states a visual rule that the rebrand replaced, it
says so.

### Working design: reading, implementation and agent use (2026-10-29)

From 2026-10-29, the redesign is not bound to the layout of the old site:
it is rebuilt to whatever design serves its uses best. The uses are reading
and understanding on a phone, implementation on a PC, and reliable
documentation retrieval and task assistance for agents. The logo is renewed
as part of the redesign; the name remains ngx_mruby. The homepage preview
below is an intermediate comparison, not a finished brand.

Implementation direction, subject to verification rather than a new runtime
API decision:

1. Keep one documentation source. Generate page-level Markdown and a compact
   machine-readable index from the same source/route/sample pipeline as HTML.
   Include the documentation version, source revision, source path, language,
   canonical HTML URL and sample provenance. Keep stable v2 and development
   v3 in separate indexes. A missing translation must name its English
   source instead of pretending to be Japanese documentation.
   The machine entry points are `/llms.txt`, `/ja/llms.txt`,
   `/v2/llms.txt` and `/v2/ja/llms.txt`; each has an `llms-full.txt`
   sibling. The index follows the [llms.txt format](https://llmstxt.org/)
   and groups links to canonical page Markdown. Full files retain each
   complete export, including version, language, source revision/hash,
   dirty state, development notice and unreleased-note status. Relative
   links and fragments within a bundled document resolve against its
   `html_url`, stated before that document body. Missing translations
   remain explicitly English. HTML advertises the matching index with
   `rel="describedby"` and the canonical Markdown with
   `rel="alternate" type="text/markdown"`.
2. Present the version and prerequisites before commands. On PC, bring the
   configuration, Ruby, request and expected result together with copyable
   code and links to API constraints. On phones, prioritize reading order,
   short sections and legible text rather than fitting a desktop workbench
   into a narrow viewport. Preserve stable routes and heading anchors.
3. Provide a visible Markdown/source route on documentation pages and a
   concise starting point for agent-assisted tasks. It must link to build
   requirements, execution phase/lifetime limits, reproducible examples,
   failure checks and verification. Do not fabricate a known-good result or
   silently present planned agent-proxy behavior as an available feature.
4. Validate the machine path with representative tasks: starting the correct
   version, choosing a handler for a phase, and finding the constraints of an
   upstream setter. A reader using only the exported material must find the
   version, prerequisites, source and verification evidence without guessing.
   Check version isolation, link targets and example fidelity automatically;
   use an independent reader for the task exercise. A standalone llms.txt is
   not sufficient evidence of agent usability.
5. Expand implementation guidance from reviewed code and tests, not just
   page summaries: normal and error cases; argument types, return values and
   exceptions; valid execution phases, lifetime and worker constraints; and
   versioned configuration/Ruby/request/expected-result examples. Each
   example names the case that checks it. Internal stress fixtures and
   deliberately invalid configurations are not recommendations. Preserve
   enough detail for an agent to implement a task without guessing.
6. Publish performance evidence with its method: tested source/base commits,
   nginx/mruby versions, build options, OS/CPU when actually recorded,
   request/workload counts, warm-up, repetitions or known variability,
   reproduction steps and limits. Distinguish historical measurements from
   current guarantees. Do not invent missing environment details or compare
   numbers from different conditions as a product superiority claim. The
   existing callgrind lane is an initial evidence source, not a throughput
   benchmark. Link back to the public CI artifact and comparison report.
7. The visual language is that of `site/DESIGN.md` (the rebrand replaced
   the dark navy/graphite and metallic direction of this item). Publish
   coherent iterations after the normal PR, independent-review and
   deployment checks; iterative deployment of the site is allowed since
   2026-10-29. This is not authorization for a v3 software release. No new external service, account, payment or
   authentication change is needed for these static site capabilities.

#### First retrieval experiment and remaining content work

The preview exports 51 development and 16 stable source pages, each from
its HTML source pipeline, at `/markdown/<route>.md` and
`/v2/markdown/<route>.md`, indexed by `/docs-index.json` and
`/v2/docs-index.json`. These are source-language pages: Japanese HTML
fallbacks link to English Markdown. Metadata records the release line,
channel, language, source revision/hash and dirty state; an edited source
has no misleading link to its old bytes at HEAD. Sources not yet present
in HEAD stop export. The generator retains full Markdown bodies for the
build checker, and preserves code while omitting display word breaks and
SVG. Diagram labels and source provenance remain; label order is not a
claim about connections. The page footer exposes the outputs. The v2 channel is
`maintenance`, not a release guarantee. Its shared banner and machine metadata
read the latest reachable stable release tag and newer release-note filenames
from the documented source tree. They name the released tag and unreleased
versions without duplicating version constants in components. A full-history,
full-tag checkout is required; no tag fails the build instead of guessing.
Examples keep their explicitly tested target (such as the released tag in the
installation guide), which can differ from maintenance-branch API changes.

An independent reader using only those outputs could identify version and
sample provenance, and distinguish callgrind instruction counts from
throughput. It also found substantive gaps, which export alone does not fix:

- The stable install page had historical version/output/path examples.
  [PR #660](https://github.com/matsumotory/ngx_mruby/pull/660) replaces them
  with a versioned source-build and HTTP walkthrough, executed on released
  ngx_mruby 2.7.2 with nginx 1.31.8. Its local preview is verified; the
  stable PR and its current CI remain the authoritative publication record.
- The development upstream API lacked constraints documented by the stable
  fixes. [PR #658](https://github.com/matsumotory/ngx_mruby/pull/658), merged
  into next at `258c852fa`, supplies that text and is included in this branch.
  Planned rejection of HTTP setter hostnames and exception normalization
  are not implemented by this site change. Check the actual source contract
  when reading examples; future runtime changes need their own tests.
- Historical performance tables must stay beside their recorded conditions.
  Add current, reproducible comparisons only from actual runs and preserve
  missing-environment and upstream timing limitations.

The export and first two source corrections are implemented; this is not
a claim that agent-assisted implementation coverage is complete. The next content pass will connect prerequisites,
complete examples, errors and verification before broadening the landing page.

Logo direction C was selected on 2026-10-29, for its balance in black and
white. The metallic treatment with a gold inset that was chosen the same
day for large displays is replaced by the rebrand: the site and the sharing
cards use the flat C mark (`site/DESIGN.md`, "Components"). The favicon uses
white on an opaque dark tile for visibility in either browser tab theme. The
Geist Mono wordmark keeps `ngx_mruby`.

Assets: the header uses the flat mark; the favicon points to the
background-backed SVG; the README and the sharing metadata use the sharing
card of `site/scripts/render-brand.mjs`.
The old `site/public/favicon.png` and `misc/logo.png` remain for comparison
and existing links. Source geometry, surface treatment and favicon background
are distinct. The reference photographs, kit builder, kit README, QA sheet
and temporary metadata are not repository assets. Each deployment reviews the changed favicon, header and home together.

### Homepage revision of 2026-10-29

The revision of 2026-10-29 made the site more technical and engineer-facing,
with richer code and terminal examples. It showed the actual
HTTP exchange of a test in labelled code blocks, and added no fictional shell
prompt or operating-system chrome; this superseded the earlier blanket
rejection of terminal motifs. The navy and graphite palette, the copper
accent and the metallic SVG family that this revision introduced are
replaced by the rebrand (`site/DESIGN.md`).

- `home-v3.css` shares paragraph spacing between the hero and section
  introductions, with widths chosen for their roles.
  The routing figure shows the request, Ruby mapping and response; the local
  trial follows as a sequence. Independent use cases share desktop rows and
  stack on narrow screens. Each retains its own guide or design link.
- The home title uses `clamp(2.375rem, 1rem + 4.5vw, 4.5rem)` in English
  and `clamp(2rem, 1rem + 3.5vw, 3.5rem)` in Japanese. Other text retains
  the existing type scale, gutters and spacing tokens. Controls retain a
  minimum height of 44 px and visible focus rings.
- `Sample.astro` reads the same case and fixtures as before. Its caption
  identifies the compared response fields, date and commit; no measured
  performance or terminal output is invented. v3 is labelled development
  and the stable v2 documentation has its own link. The agent proxy guide
  retains the distinction between current implementation and planned work.
- `check-home.mjs` checks the actual code and fixture text, provenance and
  the absence of unsupported performance claims.
- Python bytecode from the site checks is ignored only under
  `site/scripts/__pycache__/`; source, tests and documentation remain
  visible to Git. Screenshots and local work records are not committed.

### What the newest pre-release gives now (2026-11-25)

Superseded by [Homepage direction adopted on 2026-12-08](#homepage-direction-adopted-on-2026-12-08):
the home pages no longer have the section "What 3.0.0-beta.1 gives you
now" or its measured table, and keep measured comparisons in the release
evidence and the technical guides (item 4 there). This subsection is a
historical design record of that section; see the direction for version
links, the presentation of capabilities and performance evidence. The
paragraph on the rows of the table below says where they came from, and
that the site keeps no perf report now.

The rebrand (confirmed by the owner on 2026-12-08) changed three parts of
the layout below, which `site/DESIGN.md` now holds: the capabilities read in
one column at every width, the three new ones in full and the five earlier
ones short, so that the page keeps one reading path; the columns of the
measured table are all `--space-4` apart; and below 36rem the table becomes
one row per scenario with the label above each value, which the subsection
of 2026-12-07 below had not adopted.

"Presenting v3" in AGENTS.md asks the pages that present v3 to show what
it gives now and where it is heading. The home pages do it in three places,
each kept apart from what is planned:

- **The status line of the hero** keeps two lines. The first names the
  version in development and links to the newest pre-release above the
  stable release (`latestPrereleaseTag` in `site/scripts/lib/release-state.mjs`,
  from the git tags at build time, none once that version has its stable
  release); the second keeps the stable documentation and the release badge
  of the newest stable tag. A reader sees in one place which release to try
  and which to run in production.
- **"What 3.0.0-beta.1 gives you now"** (`V3Now.astro`, the newest pre-release of v3) follows the hero,
  before the routing example, so that the measured change and what a
  configuration or script can use come before the example of one use. It
  has three parts:
  - the introduction at the reading measure (4.4), with the link to the
    release;
  - the measured change: a heading that gives the month and the release it
    was compared with, a table of the three largest decreases in percent of
    the total per request and every row that rose (four rows for v3.0.0-beta.1), and
    the method under it. The sentence above the table counts the scenarios
    that both releases can run: the four `dict_*` scenarios need
    `mruby_shared_dict`, the two `peer_hook_*` and the two `first_byte_*`
    scenarios need `mruby_upstream_first_byte_timeout`, the three
    `event_*` scenarios, `responses_event_filter_50` and
    `reference_stream_50` need `mruby_output_event_filter` and the other
    directives of v3 that the reference proxy uses, and the four `json_read_*` scenarios need `Nginx::Request#body_json`,
    which v2.7.19 does not have, so the report gives them as `n/a`, and they
    are not in the count. The table shows the total per request, not the
    column that the comparison judges, so the two rows of that column at
    `FAIL` (`sleep` and `stream_sleep`, accepted on 2026-12-06 for this
    comparison) are not on the page; the pull request has them. Values compared side by
    side go into a table, and an enumeration into a list (Digital Agency design system, description list,
    updated 2026-09-09: https://design.digital.go.jp/dads/components/description-list/).
    The month stays in the heading, not in a note, and the numbers of the
    cells are in the monospace face (4.3, item 2; Q8), with the column
    headers, the versions included, in the text face. The table fits
    402 px without scrolling (4.9): its cells drop the minimum width of the
    documentation tables, numbers do not break, and the labels of the
    first column wrap. The last column, the change, starts `--space-4`
    after the column before it (16 px at 402 px, 12 px before 2026-12-07),
    so that two numbers side by side read as two; the other columns keep
    `--space-3`, so that the page does not scroll sideways at 320 px, where
    the English table crosses its 280 px text box by 15 px into the
    gutter (known, not fixed).
    The rows came from the perf report of v3.0.0-beta.1 against v2.7.19
    in `site/src/data/`, copied from #935 (the newest v2 release as the
    base, made as "Before a tag" in AGENTS.md describes), and
    `check-home.mjs` compared the table with it, so that no number was
    typed by hand. Since the table left the home pages, no page reads a
    perf report, and the site keeps none: the comparisons are in the pull
    requests of the checks before the tags, the release evidence of
    item 4 of the direction. `check-home.mjs` now fails a home page that
    shows a benchmark image or a performance figure (Q8);
  - the capabilities, in two lists: first the three that the release adds
    (`Nginx::Request#body_json`, `mruby_output_event_filter` and the
    reference implementation of the agent proxy built on them, with the
    final mruby 4.1.0 in the introduction), then the five that the pre-releases up to
    v3.0.0-alpha.5 changed against v2. Each list is a `ul` whose items have
    a heading, two to four sentences and one link to the guide of the
    capability, whose text says where it leads; the items are two per row
    from 801 px and one column below, as the use cases are laid out. A
    paragraph in the body role introduces each list and says what its items
    have in common, and the second list is set apart from the first by
    about twice the gap between the items of a list (`--space-9` against
    `--space-7`, and `--space-8` against `--space-6` below 801 px), so that
    the two groups read apart (proximity, 4.5); no heading level, size or
    frame is added. The headings and link texts of the items use the titles
    of the guides they link to, and the third item calls the example the
    reference implementation of the agent proxy, as the paragraph of the
    parts does. The U.S. Web Design
    System's collection asks for six items or fewer in each collection, a
    `ul` with an `li` per item, related items in a collection whose title
    makes its theme clear, a heading per item and unique link text instead
    of "read more" (https://designsystem.digital.gov/components/collection/,
    read on 2026-11-25 and again on 2026-12-07). With the three parts of
    v3.0.0-beta.1 one list would have eight items, so the items are grouped
    by the release that brought them, which is also what a reader of
    v2 or of an earlier pre-release asks first, and each capability keeps
    its own item and guide, as the decision of 2026-12-06 asks. The first
    list belongs to the release that the report names: `V3Now.astro` stops
    the build when the report names another release, so that a new
    pre-release reviews both lists.
- **The future use cases** keep their statuses and name, before them, the
  parts of an AI gateway that the release above has (the shared dictionary,
  the first-byte deadline, the event filter and the JSON body read, with
  the reference agent proxy built on them), the part of step 7 of the plan
  that is still a design (the non-blocking socket API with Redis, for
  budgets shared across hosts), and a link to step 7 of the plan. When a
  part is on `next` and in no pre-release yet, this paragraph names it with
  a link to its explanation until a pre-release has it.

### The shared dictionary on the home page, and one explanation per v3 feature (2026-12-06)

Historical design record. The [current homepage direction](#homepage-direction-adopted-on-2026-12-08)
places the shared dictionary in the usage-budget example and its guide.

The decision of 2026-12-06 put the shared dictionary
(`mruby_shared_dict`, `Nginx::SharedDict`, since 3.0.0-alpha.4) forward as
the feature that 3.0 adds, in a section of its own directly below the hero,
with the hero's text unchanged, and explained each feature that only v3 has
one by one. This section records the sources read for that section and the
principles taken from them.

Sources read on 2026-12-06:

- Nielsen Norman Group, "Inverted Pyramid: Writing for Comprehension",
  https://www.nngroup.com/articles/inverted-pyramid/
- GOV.UK Design System, "Warning text",
  https://design-system.service.gov.uk/components/warning-text/
- GOV.UK Design System, "Details",
  https://design-system.service.gov.uk/components/details/
- U.S. Web Design System, "Summary box",
  https://designsystem.digital.gov/components/summary-box/
- U.S. Web Design System, "Process list",
  https://designsystem.digital.gov/components/process-list/
- U.S. Web Design System, "Collection",
  https://designsystem.digital.gov/components/collection/ (read on
  2026-11-25 for "What 3.0.0-alpha.5 gives you now")

Adopted:

- **The section comes before "What 3.0.0-beta.1 gives you now".** The
  most important point comes first, because many readers read only the
  start of a page (Nielsen Norman Group, inverted pyramid). The shared
  dictionary is the point chosen for the start, so it follows the hero and
  its strip of badges, and the list of the pre-release follows it.
- **The heading says what a reader can do, and the first paragraph states
  the problem and the answer** (the inverted pyramid at the level of a
  paragraph): a counter in a Ruby global counts the requests of one worker;
  a shared dictionary counts those of all workers.
- **The code is the tested sample, visible, not folded.** The details
  component is for information that only some readers need, and must not
  hide what most of them need (GOV.UK, details). The script and its
  configuration are the subject of the section, so they are shown at the
  outer width of the home page, as the trial's code is (Shared homepage
  layout); the line of the case, the date and the commit follows them.
- **The conditions are an unordered list of short items under the code.**
  They do not follow an order, so they are not a process list (USWDS,
  process list: non-sequential steps take an unordered list). Each item
  says one condition and what follows from it.

Not adopted:

- **A summary box or another framed area.** The summary box recaps key
  details of a longer page in a frame (USWDS, summary box); here the
  section is short and its items are new information, not a recap. A frame
  around the code blocks, which have frames of their own, would nest frames
  (4.11).
- **Warning text for the counts that `get` and `set` lose.** GOV.UK keeps
  it for something important to warn about, with an icon and bold text; the
  site has no icon of that kind and no colored band (4.11; "Site design
  acceptance" forbids decorative left-edge lines). The item states the
  consequence in plain text instead.
- **A new size or a new token.** The section uses the roles of "Layout and
  type hierarchy": h2 for its heading, body text for its paragraphs and
  list, the code size for the code, the caption size for the line under the
  sample; spacing from `--space-1` to `--space-9` (4.5).

"What 3.0.0-beta.1 gives you now" does not list the shared dictionary,
which has this section; its two lists have three and five items, under the
limit of six of the USWDS collection ("What the newest pre-release gives
now" above). A feature that is on `next` and in no pre-release yet stays
out of them: the paragraph of `PlannedUseCases.astro` names it with a link
to its explanation. The visual references of "Site design acceptance" were not
inspected again for this section: it adds no new kind of element to the
home page, only the roles and the code layout that the page has.

### Code, identifiers and lists that read the same on a phone (2026-12-07)

Since the rebrand (2026-12-08), the measured table of the home pages is the
one exception to "Stacked or scrolling tables" under "Not adopted" below:
it becomes one row per scenario on phones (`site/DESIGN.md`, "Layout").

The review of the screens of #934 found six places where a reader at 402 px
cannot do what the page asks: read an identifier as one word, tell a
continued line of code from a new line, read the numbers of the table of
instructions per request as separate columns, see the same example the same
length in both languages, find the guides in the order in which the
documentation index presents them, and tell the ten links of the future use
cases apart. Four of the changes were decided on 2026-12-07: the right
edge gives way to an identifier, column headers take the text face, code
takes the same line height in Japanese, and wrapped code takes a hanging
indent, with the visual lines that it adds ("Decisions" of
`docs/HANDOFF.md`). The amount of the indent, three characters, was chosen
by measurement, below. A review of #939 found the faults that this section
also records as fixed: the caps of the indent, the lines of spaces in
wrapped code, the time of a theme switch, the destination and the names of
the use-case links, and the right-edge exception. This section records the sources
read, the principles adopted and not adopted, and the measurements; the
earlier rules that it changes are rewritten where they stand (4.3, 4.4,
4.6, 4.9, the section of 2026-11-25, "Reading the planned use cases" and
5.4). Values were measured in WebKit at 402 by 664 px and in Chromium at
1440 by 900 px (patterns of "Site design acceptance"), with the Japanese
face set to Noto Sans JP as `check-styles.mjs --ja-face noto` does, and at
320 px and at 200% code text where reflow was at stake.

Sources read on 2026-12-07:

- W3C, CSS Text Module Level 3, https://www.w3.org/TR/css-text-3/
  (5.1 `word-break`, 5.3 `hyphens`, 5.4 `overflow-wrap`, 5.5 line breaking
  details; `white-space: pre-wrap` and `break-spaces`)
- W3C, Requirements for Japanese Text Layout (JLREQ),
  https://www.w3.org/TR/jlreq/ (3.1.7 Characters Not Starting a Line,
  3.1.8 Characters Not Ending a Line, 3.1.10 Unbreakable Character
  Sequences, item 6, and 3.2.6, item 1: a Western word is not broken across
  lines except where hyphenation is allowed)
- Unicode Standard Annex #14, Revision 57,
  https://www.unicode.org/reports/tr14/ (LB13, LB15d, LB28, HY)
- W3C WAI, Understanding SC 1.4.10 Reflow,
  https://www.w3.org/WAI/WCAG22/Understanding/reflow.html
- W3C WAI, Understanding SC 1.4.8 Visual Presentation,
  https://www.w3.org/WAI/WCAG22/Understanding/visual-presentation.html
- W3C WAI, Understanding SC 2.4.4 Link Purpose (In Context) and SC 2.4.9
  Link Purpose (Link Only),
  https://www.w3.org/WAI/WCAG22/Understanding/link-purpose-in-context.html,
  https://www.w3.org/WAI/WCAG22/Understanding/link-purpose-link-only.html
- W3C WAI, Understanding SC 3.2.3 Consistent Navigation,
  https://www.w3.org/WAI/WCAG22/Understanding/consistent-navigation.html
- WHATWG HTML Standard, the `hreflang` attribute,
  https://html.spec.whatwg.org/multipage/links.html#attr-hyperlink-hreflang
- Digital Agency design system, typography,
  https://design.digital.go.jp/dads/foundations/typography/, and table,
  https://design.digital.go.jp/dads/components/table/usage/
- GOV.UK Frontend, table mixin,
  https://raw.githubusercontent.com/alphagov/govuk-frontend/main/packages/govuk-frontend/src/govuk/components/table/_mixin.scss;
  GOV.UK Design System, spacing,
  https://design-system.service.gov.uk/styles/spacing/, and tag,
  https://design-system.service.gov.uk/components/tag/
- GOV.UK publishing guidance, Add links (the page gives no date),
  https://guidance.publishing.service.gov.uk/writing-to-gov-uk-standards/writing-guidelines/add-links/
- U.S. Web Design System, table, collection and side navigation,
  https://designsystem.digital.gov/components/table/,
  https://designsystem.digital.gov/components/collection/,
  https://designsystem.digital.gov/components/side-navigation/
- Nielsen Norman Group, "Alphabetical Sorting Must (Mostly) Die",
  https://www.nngroup.com/articles/alphabetical-sorting-must-mostly-die/
- Expressive Code, Word Wrap,
  https://expressive-code.com/key-features/word-wrap/
- PEP 8, indentation, https://peps.python.org/pep-0008/
- Matthew Butterick, Practical Typography, Tables,
  https://practicaltypography.com/tables.html
- MDN, `container-type` and `font-variant-numeric`,
  https://developer.mozilla.org/en-US/docs/Web/CSS/container-type,
  https://developer.mozilla.org/en-US/docs/Web/CSS/font-variant-numeric

Adopted:

- **A Latin identifier inside Japanese text is a word.** It breaks only at
  the browser's own break opportunities (UAX #14), and inside the word only
  when it is wider than the line (`overflow-wrap: anywhere`, CSS Text 3
  5.4). Western words are not divided at the end of a line except at
  hyphenation points (JLREQ 3.1.10 item 6, 3.2.6 item 1). Japanese
  characters still wrap one by one (`word-break: normal`, `line-break:
  strict`), and no `keep-all` or `<wbr>` is added to prose. `word-break:
  break-all`, which allows a break between any two letters (CSS Text 3
  5.1), is removed from inline code; its selector also reached the code
  blocks inside list items of the Japanese pages. The generator puts
  `<wbr>` into long names only in headings and table cells, where a name is
  often wider than its box; in prose those `<wbr>` added breaks that the
  reader did not need. Breaks after a hyphen, a slash or a dot remain: CSS
  keeps a break after U+002D under `hyphens: none` (5.3), and
  `white-space: nowrap` would overflow at 320 px (WCAG 1.4.10).
  On the Japanese pages at 402 px, the breaks between two letters or digits
  inside inline code went from 4254 to 49, and those inside a name that
  fits the line from 3859 to 2; at 1440 px from 1988 to 5. The breaks
  after a hyphen, a slash or a dot inside inline code went from 1013 to
  1353 at 402 px, since a long name now breaks there instead of between
  letters.
- **A continued line of code starts to the right of the text of its own
  line.** Expressive Code's `preserveIndent` and `hangingIndent: 3` indent
  the wrapped part from the line's own indentation, and copying keeps the
  original line (Expressive Code, Word Wrap); a continued line is indented
  further than the body of its block (PEP 8). The site indents
  continued lines and accepts the visual lines that this adds; the
  amount, three characters, was chosen by measurement. The examples indent
  by 2 (Ruby, JSON) and 4 (nginx). Images of 1, 2 and 3 characters were
  compared, and the continued lines that start where another line of the
  same block starts its text were counted on every v3 page at 402 px: 2
  with 1, 560 with 2 and 4 with 3. Two puts a continued line where the
  child lines of a Ruby block start; one moves it by 9 px only. The sh and
  console blocks of the site hold commands and scripts, not terminal
  output, so they keep the indentation too.
- **The indent stops where a deep line still has room.** Meaningful
  indentation should shrink when text is enlarged (WCAG 1.4.10,
  Understanding). The indent stops at 15 characters, and at 5 while the
  code area holds fewer than 32 characters (200% text, or 320 px, on a
  phone; the samples of the home page hold 33 and 35 at 402 px, and a
  narrow cap there put lines indented by 4 left of their text). Both caps
  are odd, so a capped continued line does not stand where a line indented
  by 2 or 4 starts its text, and 5 keeps a line indented by 4 continuing
  right of its text. Capping at half of the code area left about 8
  characters for the text of a deep line at 200%; with these caps the
  narrowest room is 9.9 characters in `check-code-layout.mjs` (10.8 at 200%
  and 18.6 at 320 px on nine code pages; a narrow cap of 3 gave 14.2 and
  23.4 but put lines indented by 4 left of their text). While the code area holds 36 characters, more
  than the deepest indent of the examples (27 spaces), the indentation of
  a line is `white-space: pre`, so that a line does not start with a
  visual line of spaces alone; below that the indentation wraps and never
  crosses the edge.
- **No visual line of spaces in the middle of a line of code.** A run of
  spaces in a line, such as the spaces before an aligned comment, hangs at
  the end of a visual line (`white-space: pre-wrap`, CSS Text 3), and the
  line clips what hangs past its edge (`overflow-x: clip`), which WebKit
  otherwise counted as overflow at 200% on `/reference/ruby/` and
  `/releases/migration/`. `break-spaces` on the whole line made such runs
  a visual line of their own, so that the comment read as a separate line
  after an empty one (15 such lines at 320 px and 108 at 200% on seven
  code pages; 0 now). The indentation at the start of a line keeps
  `break-spaces`.
- **The indent of a line is a class, not a custom property.** Expressive
  Code writes `style="--ecIndent:Nch"` on every line; `ec.config.mjs` turns
  it into the class `ec-indent-K` (K the indent, capped at 15) and
  `data-ec-indent="N"`, and `site.css` gives each class its padding and
  text-indent. A custom property on every line, inherited by every token
  of the line, and a container unit on every line made Chromium resolve
  every line again when the theme or the width changed. On
  `/reference/ruby/` (689 lines), Chromium at 402 px with a CPU four times
  slower, median of 5, a click on the theme button (Event Timing) takes
  184 to 216 ms before the indent (medians of runs on different hours),
  264 ms with the first form of the indent, and 200 to 224 ms now (single
  clicks up to 240 ms); a change of the page width that does not cross the
  narrow cap 31, 93 and 32 ms, and one from 402 to 320 px, which crosses
  it, 36 ms before and 64 to 75 ms now. About 16 ms over the base are the
  rules of the indent classes: without the classes the click took 184 ms.
  The theme switch of that page stays at or a little above the 200 ms of a
  responsive interaction on a slowed phone; other pages stay near or below
  120 ms.
- **Code blocks are set the same way in both languages.** Their content is
  monospace Latin text: no line of code on the site has kana or kanji. They
  take a line height of 1.5 in both languages (`--leading-code`), as the
  Digital Agency design system sets all of its Mono styles at 150%.
  Japanese body text keeps 1.8. The value also stays at the 1.5 that WCAG
  1.4.8 (AAA, paragraphs) asks of text. Code blocks set `line-break:
  normal` in both languages: WebKit applies one set of break rules for
  `auto` and another for an explicit value, and the Japanese pages
  inherited the `strict` of their body text, so the same example wrapped
  differently on the two pages; the `word-break: break-all` of inline code
  also reached the code blocks inside list items of the Japanese pages
  until it was removed. At 402 px on the v3 pages, `normal` gives
  9750 visual lines and 568 breaks inside a word, the inherited values 9795
  and 688. The title row of a code block may hold Japanese, so it keeps the
  navigation line height; the frame of a block with a title is therefore
  about 3 px taller on a Japanese page, and `check-code-layout.mjs`
  compares the `pre`.
- **Column headers of tables are in the text face, and the monospace face
  is for the numbers of the cells.** A numeric column header is
  right-aligned like its column, and tabular figures apply to numeric cells
  only (GOV.UK Frontend, table mixin; the U.S. Web Design System's table
  asks no monospace face for numbers that are not added up). Header digits
  still align through `font-variant-numeric: tabular-nums` (MDN). A version
  number in a data cell stays monospace (4.3, item 2).
- **Numbers in adjacent columns are visibly apart.** Larger cell margins
  are the most effective way to make a dense table legible (Butterick).
  The home table keeps 402 px without scrolling (4.9) and adds `--space-4`
  before its last column only, which keeps the page free of sideways
  scrolling at 320 px. At 402 px the numbers of the head release and of
  the change stand 16 px apart (12 px before), short of GOV.UK's 20 px.
- **The guides follow the order of the documentation index, in both
  languages.** Navigation is grouped by reader task ("Site design
  acceptance"). An alphabetical order helps only readers who already know
  the exact name (Nielsen Norman Group). The index presents the guides as
  tasks, install first and the unverified design and the planned uses
  last. `SIDEBAR_ORDER` holds the order, and `check-v2.mjs` compares it
  with the links of the built index. Ordering the same way in both
  languages keeps the previous and next links and the position after a
  language switch the same (WCAG 3.2.3). At 1440 by 900 px in English, the
  guides below the fold are now edge-control and the use cases of v2,
  instead of tcp and upstream-headers; readers miss what is below a long
  list (U.S. Web Design System, side navigation).
- **The open menu shows the current page.** On a phone the sidebar is a
  menu that is closed when the page opens; the sidebar's script scrolls the
  current row into view when the menu opens, not only on load.
- **Every link says where it leads, and a Japanese page says when the
  destination is in English.** The purpose of a link must be clear from its
  text or its programmatic context, and a preceding heading is not part of
  that context (WCAG 2.4.4; technique H80 is advisory). Links to different
  destinations get different text, links to the same destination
  consistent text (WCAG 2.4.4 and 2.4.9). Link text is not reused for
  different pages, and a link to a page in another language says so
  (GOV.UK, Add links). `hreflang="en"` is added, but it is advisory (HTML
  Standard), so the visible text carries the language. The links of the
  future use cases lead to the row of the use case in the ledger of
  `docs/proposals/edge-control.md`, an `<a id="row-...">` in its first
  cell, which GitHub keeps as `user-content-row-...`. One rule for their
  text in both languages, on the home page and in the guides: it holds the
  name of the row as the ledger gives it, which the reader finds there;
  Japanese adds the name of the Japanese guide and the language,
  「<Japanese name>」の行を英語で読む：<row name>.

Not adopted:

- **Inline code as `inline-block`.** An atomic inline creates break
  opportunities on both sides (CSS Text 3 5.5), which put a Japanese comma
  at the start of a line.
- **`white-space: nowrap` or U+2011 for identifiers.** nowrap overflows at
  320 px and 200% (WCAG 1.4.10). U+2011 changes the copied text.
- **Line numbers for code blocks.** They add a dependency and take three or
  four of about 38 characters per line at 402 px.
- **Japanese code at 1.7.** It made the same example about 12% longer on
  the Japanese page, and English code at 1.7 would be looser than English
  body text.
- **The indentation of code as `white-space: pre` at every width, or as an
  `inline-block` capped at half of the code area.** The first scrolled 6
  blocks sideways at 200% text; the second left as many lines whose first
  visual line holds only indentation (79 at 402 px).
- **The indent capped with viewport units, or steps of the cap set on each
  block.** The cap of viewport units does not follow text that is
  enlarged in the code alone; a custom property for the cap, changed by
  container queries on each block, made the width change take 150 ms.
- **`hanging-punctuation: allow-end` on Japanese text.** It cut the lines
  that start with 、 or 。 at 402 px from 13 to 4 in WebKit, but the hanging
  marks end 6 px from the edge, inside the 20 px gutter of 4.5.
- **`--space-5` in every column of the home table.** It widened the
  English table to 327 px and scrolled the page sideways at 320 and 340 px.
- **Stacked or scrolling tables** (U.S. Web Design System; Digital
  Agency). 4.9 and the decision of 2026-11-25 keep this table at 402 px
  without scrolling.
- **Ordering the guides by their titles.** Sorted with
  `Intl.Collator('ja')`, the Japanese titles fall into Latin, kana and
  kanji runs, not into kana order. English titles begin with verbs.
- **Distinguishing the links only with `aria-label`.** Sighted readers
  would still see ten identical links.
- **Removing the status label of a use case or the status word from its
  first Japanese sentence.** The label is the status (GOV.UK, tag; the
  decision of 2026-11-25). In Japanese, the word marks what does not exist
  yet, as "could" and "would" do in English, and the build's check of the
  ledger depends on it. The repetition is kept on purpose.
- **The last line of a link or a paragraph as a criterion.** The rule on
  one or two characters on the last line applies to h1 to h4 only
  (decision of 2026-11-27).

Known, not fixed here:

- A break after a hyphen, slash or dot inside an identifier
  (`3.0.0-|alpha.4`).
- Lines whose first visual line holds only their indentation, where the
  code area holds fewer than 36 characters: 840 in all the conditions of
  `check-code-layout.mjs`, of which 692 on the v3 pages with the code text
  at 200% (8 of them at 402 px) and 6 in the two home samples at 402 px
  (83 lines on the v3 pages at 402 px before).
- Gaps of 2 em or more in the middle of a Japanese block whose longest line
  reaches the edge, which the right-edge check counts and does not fail
  (402 px, Noto): 1066 lines before and 4265 now. Of these, 976 and 4110
  stand before a Latin unit that did not fit (names no longer break
  inside), 64 and 73 before Japanese that does not start a line (small
  kana, the prolonged sound mark, closing punctuation; JLREQ 3.1.7), 12 and
  52 before a name that UAX #14 binds to the Japanese before it (no break
  before a full stop, a quote or a hyphen: LB13, LB19, LB21), and 14 and
  30 others: lists of quoted names or of versions joined by 、 that move
  together, and names in table cells (`check-japanese-lines.mjs --middle`
  lists them).
- Lines that start with 、 。 or ）, which a name as wide as the line pushes
  there (the last break of `overflow-wrap: anywhere` falls between the
  name and the mark): at 402 px in WebKit, 9 -> 13 on `/ja/` and 1 -> 3 on
  `/v2/ja/` (`check-japanese-lines.mjs` counts them).
- Two breaks inside a name that fits the line, on `/ja/releases/v3.0.0/`
  (a page of `NOTES_ONLY` until #970): `.waitp|id` and `.locatio|n` after 、. UAX #14
  allows no break before the full stop (LB13) and 、 does not start a line,
  so 、 and the name form one unit wider than the room left, and
  `overflow-wrap: anywhere` breaks the name.
- At 320 px in WebKit, the box of inline code (with its padding) crosses
  the right edge of its paragraph by 2 to 4 px in 8 places on the 57
  Japanese pages (1 before), as long names no longer break inside; no page
  scrolls sideways.
- At 320 px, the home table crosses the 280 px text box by 15 px into the
  gutter (11 px before the change), without a page scroll.
- A numeric column header written as code in the Markdown (`b3df70f` in
  the performance table of `/releases/v2.7.1/`) stays monospace, as code
  (4.3, item 2).
- On `/v2/ja/`, failures of `check-japanese-lines.mjs --v2-ja` that
  predate this section, in the Japanese release notes of v2 on `master`
  (a heading that ends with one character on the release notes of v2.7.1
  to v2.7.3, an h3 of v2.7.1 at 1440 px); `check:ci` checks `/v2/ja/`
  itself. The English pages of v2 under `/v2/ja/` no longer fail on their
  English titles: since #952 the check measures only their notice.

Checks:

- `check-css.mjs`: no `word-break: break-all` in the built CSS.
- `check-japanese.mjs`: no `<wbr>`, U+200B or U+00AD between Latin
  characters outside headings, table cells, code blocks and figures (their
  captions included in prose).
- `test-sync-docs.mjs`: `<wbr>` in names of headings and table cells only.
- `check-japanese-lines.mjs`: at 402 px, no line break between two
  letters, digits or underscores of a Latin name in inline code or a link
  that fits its block; the exception of the right edge (4.9), with the
  first unit of the next line; the counts of blocks that take it, of lines
  that start with closing punctuation (JLREQ 3.1.7) and of the gaps in the
  middle of blocks by what follows them, printed, not failed (`--middle`
  lists the gaps that no unit explains); `--v2-ja` measures the Japanese
  release notes under `/v2/ja/` in full; on the v2 pages that show the
  English text under the notice `v2-english`, it measures only that
  notice, as it does on the English fallback pages of v3.
- `check-code-layout.mjs`: at the text size of the patterns, no continued
  line that the narrow cap puts left of its text; every continued line of a wrapped code line
  starts at least half a character right of the first non-space character
  of its logical line, measured from the rendered positions, with lines
  whose first visual line is only indentation, lines at the indentation
  cap (by `data-ec-indent`) and breaks inside JSON tokens counted
  separately; no visual line of spaces only after the first of a line; the
  narrowest room for the text of a continued line is printed; and the same code
  block, as wide on both pages, has the same height on the English and the
  Japanese page.
- `check-styles.mjs`: no `th` starts with the monospace face, and `td.num`
  does; the line height of code blocks is 1.5 times their font size; at
  402 px, the text of two cells of numbers side by side in a table row is
  at least 16 px apart.
- `check-v2.mjs`: the guides of the sidebar follow the order of the first
  links to them in the index, and the English and Japanese orders match;
  at 402 by 664 px in WebKit, the row of the current page is in view once
  the menu opens.
- `check-home.mjs`: no two links in `main` share a text with different
  destinations; on `/ja/`, a link to an English Markdown file on GitHub
  says 英語 and has `hreflang="en"`; each link of a future use case leads
  to the `<a id="row-<data-use-case>">` of its row in
  `docs/proposals/edge-control.md` and holds the name of that row; the
  built guides link every row of the ledger, the English one with the row
  name and the Japanese one with the text of the Japanese home page.

## 5. Tooling

### 5.1 Requirements and recommendation

The tool must render `docs/` without committed copies, plus a home page;
serve English and Japanese; hold v2 and v3; search without a hosted
service; offer light and dark themes; highlight nginx configuration and
Ruby; serve its own fonts; deploy to GitHub Pages from GitHub Actions under
ngx.mruby.org; read without JavaScript; and be maintainable by one person.
Of seven tools (appendix B), Astro with Starlight and Hugo with Hextra
remain. **Recommendation: Starlight.** This was decided on
2026-10-15 (Q1), and the site was built with it from step 1. On
2026-11-01 it was replaced with Astro alone and components of the
repository's own: see [5.4](#54-astro-without-starlight-decided-2026-11-01).
This subsection stays as the record of why Starlight was chosen.

1. It does the most for Japanese without code of ours: Japanese UI strings,
   `text-autospace` on Japanese pages, Pagefind search that segments
   Japanese, and a fallback for untranslated pages.
2. Reading needs no JavaScript. The two places that do, the language picker
   and the light theme, are fixed by one component override and the token
   order of 4.7.
3. Pillar F already names it, so step 6 of the v3 plan starts without
   choosing again.
4. Neither tool switches versions across two branches (Starlight only through
   a community plugin "still in early development"; Hextra's own site builds
   each git ref separately), so both need a separate build under `/v2/`,
   which is what Pillar F asks for.

Its costs: a content folder fixed at `src/content/docs` with a `title`
required on every page, which `docs/` lacks (handled by the generator of
5.2); 259 required npm packages and Node 22.12 or later; six Starlight minors
in twelve months, 0.42.0 marked potentially breaking (handled by exact
versions in `package-lock.json` and by reviewing updates with the screenshot
checks of step 3). Hugo becomes the choice if the prototype of step 1 shows
that the generator cannot keep titles, last-updated dates and language
detection, or that pinned versions do not keep Starlight stable.

### 5.2 Repository layout

- `site/` on `next`: `package.json`, `package-lock.json`,
  `astro.config.mjs`, the home pages `src/content/docs/index.mdx` and
  `ja/index.mdx`, site-owned layouts and components, `src/styles/tokens.css`, `public/`
  (logo, favicon, the verification file that Q5 keeps) and `scripts/`
  (generator and checks).
- `docs/` stays the English source, `docs/ja/` the Japanese one, both
  readable on GitHub. The drawings of the diagrams of 3.5 are
  `site/src/diagrams/<name>.svg`; their labels are in the pages of `docs/`
  and `docs/ja/`.
- **The generator** (`site/scripts/sync-docs.mjs`) runs before
  `astro build`. For each Markdown file under `docs/` except `proposals/`, it
  writes a page into `site/src/content/docs/`, at the folder of its route,
  beside the committed home pages, which `.gitignore` keeps tracked while
  it ignores the rest of the folder: the
  title from the first heading (a heading with HTML stops the build, 4.4),
  `lastUpdated` from
  `git log -1 --format=%cs -- <file>` in the schema’s explicit date field, `README.md` as the folder index, relative
  links rewritten to site routes, links into `src/` or `test/` turned into
  GitHub URLs. It turns each diagram block of 3.5 into a figure with HTML
  labels around the inlined drawing, and copies each sample of 3.5 from the
  test files that pin it. The generated reference of Pillar
  F goes the same way. Nothing generated is committed.
- **Why `next`, not a separate branch**: a documentation change and its
  rendering are reviewed in one pull request, and its author builds and
  checks the site with `npm run check:ci` before the review. `gh-pages` shows what a separate branch does over
  time: no content change since 2016.
- **v2**: the site workflow checks out `master` and builds its `docs/`
  with the base `/v2/` (`site/scripts/build-v2.mjs`: the build of `site/`
  in a copy of it, with `docs/` of `master` and its own search index),
  into `dist/v2/` beside the v3 build.
- **At the promotion** (the procedure is "Promoting v3 to master" in
  `docs/DEVELOPMENT.md` on `master`), the unprefixed v3 build moves from
  `next` to `master` and the `/v2/` build from `master` to `v2.x`, whatever
  `next` becomes afterwards, so that pages of an unreleased v3.1 never become
  the current version. The environment rule of 5.3 moves with them. Step 7
  writes this into that procedure: in its step 4, a pull request to `next`
  makes `site.yml` run on and deploy from `master` and build `/v2/` from
  `v2.x`, and removes `site-v2.yml` and `site-dispatch.yml`; on the day of
  its step 5, the owner moves the deployment branch rule to `master`; in
  its step 7, the pull request to `v2.x` points the mirrored copies of
  those two workflows at `v2.x` and the dispatch at `--ref master`.
- **Check scripts in Python**:
  [check_links.py](../../site/scripts/check_links.py) resolves the relative links and
  heading anchors of Markdown files, and [contrast.py](../../site/scripts/contrast.py)
  checks the role pairs of "Colors" in `site/DESIGN.md` and the code colors
  in `tokens.css`. Both
  run with Python 3 and no packages. The other checks of section 6 are
  Node.js scripts beside them ("The site" in AGENTS.md).

### 5.3 Deployment and previews

- `.github/workflows/site.yml` on `next` runs on every push to `next` and
  on `workflow_dispatch`, not on pull requests, because since
  2026-11-02 CI is not relied on for what runs locally ("Decisions"
  of `docs/HANDOFF.md`), and the author of a pull request that touches
  `site/`, `docs/` or `examples/` runs `npm run check:ci` in `site/`,
  which runs the checks of the build job and every browser check ("Site
  CI" in `docs/test/README.md`). Pushes are not filtered by path because
  `docs/` links to files outside `docs/` and `site/` (`AGENTS.md`,
  `build_config.rb`, `.github/workflows/test.yml` and others), and the
  generator stops on a link to a path that git does not track: a merge
  that removes or renames such a file fails on its push, before it
  deploys. The build job checks out `next` with full history
  and `master`, runs `npm ci`, the generator, both builds, Pagefind and the
  checks of section 6 that need no browser, and uploads the result. The deploy job runs
  `actions/deploy-pages` (v5.0.1) with `pages: write` and
  `id-token: write`, one deployment at a time, and only when `github.ref`
  is `refs/heads/next`; actions are pinned by commit SHA (Pillar G). Step 7
  adds the deploy job, since a deployment from `next` is refused before
  the settings below and would fail every push to `next`.
- **A change to `docs/` on `master`.** `.github/workflows/site-dispatch.yml`
  on `master`, on every push (not filtered by path, for the reason above:
  the v2 pages link to files outside `docs/`), calls
  `gh workflow run site.yml --ref next` with the job's token and
  `permissions: actions: write`, and fails when it cannot name the run
  that the dispatch started. A
  `repository_dispatch` would run on the default branch, where setting 2
  refuses the deployment; a `workflow_dispatch` runs on the ref it names.
  GitHub's documentation allows that once the workflow has run, as
  `site.yml` has on `next` since step 1, but also says that the workflow
  must be on the default branch (appendix B). The check of step 6 settled
  it on 2026-10-30 (#656): with `actions: write` the job's token started
  `site.yml` on `next`, which was not on `master`; with `actions: read`
  GitHub refused the dispatch with HTTP 403. No token or `site.yml` on
  `master` is needed. `site-dispatch.yml` triggers only for pushes to `master`, so its copy
  merged into `next` does not dispatch on a push there.
- **The v2 documentation before it merges.** The author runs
  `NGX_MRUBY_V2_TREE=DIR npm run check:ci` in a checkout of `next`, with
  `DIR` the pull request's checkout, and checks its tracked Markdown
  links with `check_links.py`. The command builds the v3 pages too,
  because the v2 pages link to them and the search check needs both
  indexes. `.github/workflows/site-v2.yml` runs only on "Run workflow"
  to build and check the selected branch's v2 pages; it does not run on
  pull requests or pushes.
  Without `NGX_MRUBY_V2_TREE`, `npm run check:ci` uses `origin/master`, so
  a change to `site/` that breaks `/v2/` fails locally. On a push to
  `next`, `site.yml` checks the merged tree before deploying. A push to
  `master` dispatches that run, which builds from the new `master`.
- Settings, for the owner, both in step 7 and in this order, which follows
  the `actions/deploy-pages` README (Security considerations, items 4 and
  5, quoted in appendix B): with a source branch, the environment's
  protection rules take precedence over the source branch; with GitHub
  Actions as the source, GitHub protects the environment by default.
  1. Switch the Pages source from "Deploy from a branch" to "GitHub
     Actions" and keep ngx.mruby.org as the custom domain in the settings,
     since under a custom workflow "no CNAME file is created, and any
     existing CNAME file is ignored" (GitHub Docs); then enforce HTTPS.
     `gh-pages` stays as history. The switch may itself add a rule for the
     default branch, `master`.
  2. Give the `github-pages` environment a deployment branch rule that
     allows only `next` (only `master` after the promotion), in place of
     any rule that setting 1 added. Today the environment has none
     (`deployment_branch_policy: null`). Without a rule, a workflow pushed
     on any branch, including the `claude/<topic>` branches that agents
     push, can publish ngx.mruby.org without the review and the merge
     conditions of AGENTS.md. The GitHub Pages documentation recommends "a
     deployment protection rule so that only the default branch can deploy
     to this environment", but the default branch is `master`, so that rule
     as written would refuse the deployment from `next`.

  Setting 1 comes first, because a rule for `next` set while the source is
  still a branch would let a deployment from `next` replace the live site
  early. The pull request that adds the deploy job passes CI before the
  settings and merges right after them, since what the site serves in
  between is not documented.
- **Previews.** GitHub Pages has no public per-pull-request preview:
  `actions/deploy-pages` calls its `preview` input "only in alpha currently
  and is not available to the public". The author of a pull request that
  touches `site/` or `docs/` builds the site and takes the step 3
  screenshots locally (`npm run check:ci`, then `npm run preview`), and the
  run of `site.yml` on the push to `next` uploads the built site as a
  workflow artifact. A preview on another host needs a token that pull
  requests from forks cannot use, so it is not proposed now.

### 5.4 Astro without Starlight (decided 2026-11-01)

The site uses Astro alone and repository-owned components, replacing
Starlight. The implementation follows the remaining translations of step 5;
the handoff page remains English with a Japanese notice. This replaces the
tool of Q1 (section 7) and the recommendation of 5.1. The place (`site/` on
`next`), generator, `/v2/` build, checks, section 4 design and deployment
of 5.3 stay.

The change is meant to leave every page as it is today, for readers and
for search engines. Where the output may differ, this section says so;
any other difference is a defect of the change.

**Why.** Measured on `next` at 6bb35b241 on 2026-11-01:

- The visible design is the repository's own already. `astro.config.mjs`
  replaces 8 of Starlight's components with files of `site/src/components/`
  (Banner, FallbackContentNotice, Footer, Header, PageTitle,
  MobileMenuFooter, PageFrame, ThemeProvider), and that folder holds 16
  components. The header, the menu, the footer, the banner, the fallback
  notice, the page title, the theme order of 4.7, the home pages and the
  samples are the site's.
- What remains of Starlight is plumbing: the page route and its layout, the
  content collection, the en/ja routing with the English fallback, the
  sidebar from the configuration, the table of contents, the Pagefind
  search and its dialog, Expressive Code, the heading anchors, the `<head>`
  metadata, the sitemap, the 404 page, the last-updated date and the
  previous/next links, the Japanese UI strings, `text-autospace`, and its
  base stylesheets.
- Each design change goes through an override that has to keep Starlight's
  markup. `PageFrame.astro` keeps Starlight's custom element
  `sl-sidebar-pane`, the id `starlight__sidebar`, the class
  `sl-menu-button` and the cascade layer `starlight.core`, so that
  Starlight's scripts and styles still find them; 12 of the 16 components
  import from `@astrojs/starlight` or read `Astro.locals.starlightRoute`.
  The four stylesheets of `site/src/styles/` (tokens.css 402 lines,
  site.css 905, home.css 109, home-v3.css 109) have 168 lines that name
  Starlight (`grep -c 'sl-'` per file: 93, 71, 3, 1): 105 uses of 104
  distinct `--sl-*` custom properties, 93 of them in `tokens.css`, which
  maps Starlight's variables to the site's tokens; 72 `.sl-*` class
  selectors, 54 of them `.sl-markdown-content`; and 17 `starlight-*` names.
  `site/scripts/lib/postcss-theme-colors.mjs` deletes Starlight's and
  Pagefind's color variables from their stylesheets at build time, so
  that the built CSS holds only token colors (4.6). Eight check scripts
  and `lib/code-themes.mjs` select Starlight's markup or variables.
- What the site does not override still comes from Starlight's global
  stylesheets, 955 lines in 8 files at 0.42.6 (`reset`, `props`,
  `markdown`, `anchor-links`, `asides`, `util`, `print`, `layers`), and
  from the styles of its components. Nothing in the repository shows
  which of those rules a page relies on, so an update of Starlight can
  change a page without a change here (the cost named in 5.1).

**What replaces each piece.** File names are chosen here; the
implementation may choose others and says so in its pull request.

| Piece | Today, Starlight 0.42.6 | Replacement |
|---|---|---|
| Page route and layout | Starlight injects the route of every page and renders it with its `Page.astro`, into which the overrides plug | `src/pages/[...slug].astro` renders every entry of the collection through `src/layouts/DocPage.astro`: skip link, the header of 4.10, the frame of `PageFrame.astro` (its own element name and id, no `sl-` names), the content, the table of contents and the footer. The page title is an `h1` with the id `_top`, which the skip link and the first entry of the table of contents link, and which `home-v3.css`, `check-styles.mjs`, `check-japanese-lines.mjs` and `screenshots.mjs` select. The home pages use the same layout without the sidebar and the table of contents, as `template: splash` does today. |
| Content collection | `docsLoader()` and `docsSchema()`, with the field `headline` added | `glob()` of `astro/loaders` over `src/content/docs/`, and a schema of the fields that the generator of 5.2 and the home pages write today (in the 55 entries at 6bb35b241: `title` 55, `slug` 53, `lastUpdated` 53, `head` 49, the searchable `identifiers` metadata of "Complete API names in search", `sidebar` 25, `description` 2, `template` 2, `prev` 2, `next` 2, `headline` 1), and `banner`, which `Banner.astro` reads for the v3 banner of 3.4. The schema is strict, so a field outside it stops the build. MDX for the home pages through `@astrojs/mdx` directly. The generator keeps its output and its front matter. |
| en/ja routing and the fallback | Starlight's locales `root` (English, unprefixed) and `ja`; under `/ja/`, a page without a Japanese source shows the English entry with `<html lang="ja">`, the English text in an element with `lang="en"`, and `FallbackContentNotice.astro` | Astro's `i18n` configuration (`en` default and unprefixed, `ja`) for the locale of each page and its URLs. The fallback pages are made by `getStaticPaths` of the page route, as Starlight makes them: for each English entry with no Japanese one, a `/ja/` path with the English entry, `<html lang="ja">`, the English text under `lang="en"`, the notice component and the Japanese UI. Not `i18n.fallback`: in Astro 7.3.8, its default `i18n.routing.fallbackType: "redirect"` writes redirect pages, and `"rewrite"` renders the English page as it is, without the notice or the Japanese UI (Astro's configuration reference in `astro/dist/types/public/config.d.ts`, read on 2026-11-01). The generated reference (Q2) and the v2 pages under `/v2/ja/` keep their notices. |
| Sidebar | `sidebar` of `astro.config.mjs`: two links and six groups (one link and five groups for `/v2/`), each group `autogenerate`d from a folder, ordered by `sidebar.order`, labels translated in the configuration | `src/sidebar.mjs` holds the same groups and labels for each version, and builds the entries of each group from the collection by folder and `sidebar.order`, which the generator takes from `SIDEBAR_ORDER` (the guides in the order of the first links to them in the documentation index, `docs/README.md`, which links every guide, in both languages; `check-v2.mjs` compares the two orders, 2026-12-07); entries with the same order or none follow by id, compared as Starlight compares them (`sortDirEntries` in `utils/navigation.js`), except the release notes, which follow the other pages of their group from the newest version to the oldest, compared as numbers (`compareSlugs` in `site/src/own/sidebar.mjs`), in the v3 and the v2 build. `Sidebar.astro` renders each group as `<details open>`, with the current page marked `aria-current="page"`. Starlight's `SidebarPersister`, which keeps the sidebar's state in `sessionStorage` across pages, becomes a script that scrolls the current entry into view, when the page loads and, on a narrow screen, when the menu opens; this is one of the allowed differences of the acceptance below. |
| Table of contents | Starlight's `starlight-toc` from the h2 and h3 of the page (its defaults, levels 2 to 3), after a first entry "Overview" (「概要」) that links `#_top`, with the current section marked by a script, and `mobile-starlight-toc` above the content on narrow screens | `TableOfContents.astro` from the `headings` that `render()` returns, levels 2 and 3, after the same first entry "Overview" (「概要」) linking `#_top`, under the same heading as today ("On this page", 「目次」), linking the heading ids; a script that marks the current section, and the narrow-screen variant as a `<details>` that opens without JavaScript. |
| Search | Starlight's `Search.astro`: a button with the `magnifier` icon and a `<dialog>` whose `<div id="starlight__search">` holds Pagefind's UI, which loads `@pagefind/default-ui` 1.5.2 with `showSubResults: true`, `showImages: false` and its translations, and imports its `css/ui.css` into the layer `starlight.core`; the index is written in Starlight's `astro:build:done` hook by Pagefind's Node API over `dist/` | `Search.astro` of the site: the same button, dialog, mount element (its own id) and keyboard shortcut, and `@pagefind/default-ui` with the same options, its stylesheet, the Japanese strings, and `baseUrl` and `bundlePath` from `import.meta.env.BASE_URL`, so that `/v2/` keeps `/v2/pagefind/`. `pagefind` and `@pagefind/default-ui` 1.5.2 become direct dependencies. The index is written by the same Node API calls (`createIndex`, `addDirectory` over `dist/`, `writeFiles` into `dist/pagefind/`) in a script that `npm run build` runs right after `astro build` and before `mark-num-cells.mjs`; `build-v2.mjs` runs `npm run build` in its copy, so it needs no change of its own. Pagefind's own segmentation of Japanese follows `<html lang="ja">`, which stays; the `data-pagefind-body`, `data-pagefind-ignore` and `data-pagefind-meta` attributes stay where they are. |
| Code highlighting | Expressive Code through Starlight (`defineEcConfig` from `@astrojs/starlight/expressive-code`, `useStarlightUiThemeColors: true`), with what Starlight's preprocessor adds: the Japanese texts of the copy button, the locale of each block from the page's path, `defaultLocale: 'en'`, the class `not-content` on every block, `cascadeLayer: 'starlight.components'`, and default `styleOverrides` (`borderWidth: '1px'`, and in `textMarkers` `lineDiffIndicatorMarginLeft: '0.25rem'`, `defaultChroma: '45'`, `backgroundOpacity: '60%'`); `<Code>` from `@astrojs/starlight/components` in `Sample.astro`, `HomeV3.astro` and `AgentFlow.astro` | Expressive Code standalone: `astro-expressive-code` 0.44.2, a direct dependency already, with `ec.config.mjs` importing from it, the themes of `lib/code-themes.mjs`, and the frame colors that `useStarlightUiThemeColors` took from `--sl-color-*` given in `styleOverrides` from the tokens. `ec.config.mjs` also carries what the preprocessor added: `pluginFramesTexts.addLocale('ja', { copyButtonTooltip: 'クリップボードにコピー', copyButtonCopied: 'コピーしました！' })`, a `getBlockLocale` that returns `ja` for files under `src/content/docs/ja/` (the fallback pages keep the English texts of their English entry, as today), `defaultLocale: 'en'`, a plugin that adds `not-content` to every block, a `cascadeLayer` below the site's rules, and the four style values above. `expressiveCode()` comes before `mdx()` in `integrations`. `<Code>` from `astro-expressive-code/components`. Not Astro's built-in Shiki: it has no frames, titles, copy button or display-only wrap that keeps the copied source unwrapped, which the pages and `check-code-layout.mjs` rely on (Site design acceptance). |
| Heading anchors and the direction of code | Astro 7.3.8's default Markdown processor is Sätteri (`satteri()`), not unified, and Starlight registers its transforms as Sätteri `hastPlugins`: `satteriHeadingIdsPlugin()` of `@astrojs/markdown-satteri`, then a plugin that wraps each heading in `div.sl-heading-wrapper` with an `a.sl-anchor-link` and a `<span class="sr-only" data-pagefind-ignore>` with the label `Section titled “…”` (`heading.anchorLabel`, which Starlight's Japanese strings leave in English), and one that sets `dir="ltr"` on every `<pre>` and `dir="auto"` on inline `<code>` | A Sätteri hast plugin of the site, registered on the default `satteri()` processor after `satteriHeadingIdsPlugin()`, as Starlight registers its own, writes the same wrapper, link and screen-reader label with the site's class names, and the same `dir` attributes; the heading ids stay those of `satteriHeadingIdsPlugin()`. |
| `<head>` | Starlight's `Head.astro`: `title`, description, canonical, the three `hreflang` links, Open Graph and Twitter tags, `og:locale`, favicon, the sitemap link, the `head` entries of the configuration and of each page, and `<meta name="generator">` for Astro and for Starlight | `Head.astro` of the site writes the same elements with the same values; the Starlight generator tag goes. |
| Sitemap | Starlight adds `@astrojs/sitemap` 3.7.4 when `site` is set, with the option `i18n` (`defaultLocale: 'root'`, `locales: { root: 'en', ja: 'ja' }`), so each of the 64 URLs of `sitemap-0.xml` carries `xhtml:link` alternates with `hreflang="en"` and `hreflang="ja"` | `@astrojs/sitemap` 3.7.4 as a direct dependency, with the same `i18n` option, so that the URL list and the alternates of each URL stay the same. |
| 404 | Starlight's not-found page, in English only (`dist/404.html`): its hero with the h1 "404" (`#_top`) and the tagline "Page not found. Check the URL or try using the search bar.", without `data-pagefind-body` and left out of the sitemap | `src/pages/404.astro` with the same h1, text and exclusions, and the language link of `LanguageLink.astro`, which already treats this page apart. |
| Last updated, previous and next | `LastUpdated` and `Pagination` of Starlight, which `Footer.astro` imports: `<time datetime="{ISO date}">` with `toLocaleDateString(lang, { dateStyle: 'medium', timeZone: 'UTC' })` ("Oct 31, 2026", 「2026/10/31」), and links titled with the sidebar labels | Two components of the site that write the same, from `lastUpdated` and the order of the sidebar, honoring `prev: false` and `next: false`. |
| Japanese UI strings | Starlight's `translations/ja` (31 strings: skip link, search, menu, table of contents, last updated, previous and next, 404 and others) and Pagefind's own | The strings that the pages show today, moved into `strings()` of `src/site-nav.mjs` with the same Japanese text; Pagefind keeps its own translations. |
| `text-autospace` | Starlight's `reset.css`: `normal` on elements under `:lang(ja)`, `initial` under other languages, `no-autospace` on `pre`, `code`, `samp` and `kbd` | The same three rules in the site's stylesheet (3.4). |
| Base styles | Starlight's global stylesheets, the styles of its components and the page-level rules of its `Page.astro` (`--sl-content-width: 67.5rem` without a sidebar, `scroll-padding-top` from the header and the narrow table of contents); the site also selects Starlight's class names without `sl-` (`.content-panel`, `.right-sidebar`, `.sidebar-content`, `header.header`, `h1#_top`) in `home.css`, `home-v3.css`, `site.css`, `check-styles.mjs`, `check-japanese.mjs` and `check-focus.mjs`; the fonts, `tokens.css`, `site.css` and the diagram stylesheets load through `customCss` in that order | The rules that the pages rely on, copied into `site/src/styles/` with Starlight's MIT notice, renamed to the site's classes, then reduced to those a page uses; the print rules stay a separate `<link media="print">`; the class `not-content` keeps its name, because `scripts/lib/diagrams.mjs` writes it into every diagram figure; the layout imports the fonts and the stylesheets in the same order. The `--sl-*` mappings of `tokens.css`, the `@layer starlight.*` blocks and the Starlight part of `postcss-theme-colors.mjs` go; the Pagefind part of the plugin stays. |
| Icons | Starlight's `Icon` (bars, close, magnifier, GitHub and the theme icons) | Inline SVG in the components that use them. |
| Theme and the attributes of `<html>` | Starlight's `ThemeProvider.astro` (wrapped by the site's): an inline script before paint that sets `data-theme` from the `localStorage` key `starlight-theme`, else from `prefers-color-scheme`; `Page.astro` writes `dir="ltr"`, `data-theme="dark"`, `data-has-sidebar` and `data-has-toc` on `<html>`. `tokens.css`, `site.css`, the `themeCssSelector` of `ec.config.mjs` (`[data-theme='dark'][data-theme-script]`, 4.7), `ThemeToggle.astro` and `PageFrame.astro` key on them | The layout writes the same attributes on `<html>`, and `ThemeProvider.astro` of the site writes the same inline script followed by the `data-theme-script` marker. The storage key stays `starlight-theme`, so that a reader's saved choice survives the change; the `#theme-icons` template, which only Starlight's theme picker reads, goes (an allowed difference of item 2 of the acceptance). |
| Accessibility defaults | Starlight's skip link, landmark labels, `aria-current` in the sidebar, the focus trap and `inert` of the open menu (the latter already in `PageFrame.astro`) | The same, in the site's components, measured by the checks below. |
| The `/v2/` build | `build-v2.mjs` with `NGX_MRUBY_SITE_VERSION=2`: base `/v2/`, the v2 sidebar, the v2 banner, its own search index | Unchanged; `astro.config.mjs` keeps `base`, and `src/sidebar.mjs` the v2 groups. |

**What stays.** Astro (7.3.8 today, pinned), the generator of 5.2
(`sync-docs.mjs`) and its tests, the diagrams and samples of 3.5, the
checks of `site/scripts/`, `tokens.css` and the design of section 4, the
fonts, `mark-num-cells.mjs` and `export-docs.mjs`, the workflows and the
deployment of 5.3, and the route of every page.

**Final mobile pattern (2026-11-01).** The first layer compares against
the existing 390px WebKit pattern. At the end of the rebuild, change only
`PHONE.width` in `site/scripts/lib/patterns.mjs` to 402px. Keep 1440px
Chromium.
If many one- or two-character last lines appear at 402px, adjust the font
size and characters per line first, then only the remaining fine cases by
a few characters of wording. Since 2026-11-27 the checks measure this for
headings (h1 to h4) only; body text, lists, captions and table cells may
end with a short last line (the decision of that day in "Decisions" of
`docs/HANDOFF.md`). Do not mechanically rewrite prose for the
checker or add more width/browser combinations. The parity baseline of
#708 was measured at 390px; 390px, decided in
[#707](https://github.com/matsumotory/ngx_mruby/pull/707), was the earlier baseline; this rebuild changes the pattern to 402px.

**Order.** After step 5. [#708](https://github.com/matsumotory/ngx_mruby/pull/708)
(Codex, the first layer of the site's own components) is merged into `next`.
Since the decision of 2026-11-01, the rest is one pull request, not split
into stages (section 7). The final implementation removes the selector flag
and Starlight dependency together; parity compares the recorded base-commit
build with the head, not two modes in the same checkout. The parts below
record the migration order: the first was merged in #708, and the remaining
two are implemented together.

- The plumbing beside Starlight (merged in #708): the layout, the page route, the
  collection, the sidebar, the table of contents, the search, the head,
  the sitemap, the 404 page and the base styles, built when
  `NGX_MRUBY_SITE_SHELL=own` is set (the name is chosen here). With the
  flag, `astro.config.mjs` leaves out `starlight()` and adds a small
  integration of the site that injects the page route, as Starlight
  injects its own, and `content.config.mjs` uses `glob()` and the site's
  schema. The components that both shells use read the route (locale,
  entry, whether the page has a sidebar) through one helper instead of
  `Astro.locals.starlightRoute`. CI builds both shells from the same commit
  and runs the parity check of the acceptance.
- The pages: the home pages, the generated pages and `/v2/` use the
  site's shell. The originally planned temporary
  `NGX_MRUBY_SITE_SHELL=starlight` mode is not retained in the final PR;
  the comparison uses the base-commit build instead.
- The removal: `@astrojs/starlight`, the overrides as overrides, the
  flag, the `--sl-*` mappings, the Starlight part of the PostCSS plugin
  and the Starlight selectors of the checks go; the parity check then
  compares with the build of the base commit. The pull request states the
  number of packages of `package-lock.json` before and after (the keys of
  `packages` without the root: 466 in the migration base, 417 after removal).

The pull request updates the text that it makes untrue: in AGENTS.md
the repository layout ("Astro with Starlight") and "The site"; in this
proposal 3.4, 3.5 (the fallback), item 5 of 4.3, 4.4 (`PageTitle.astro`,
the Banner), 4.5 (Starlight's columns and CSS), 4.6 ("Starlight's own
colors", "Code blocks"), 4.7, 4.10 and 5.2, and "Measure two patterns" of "Site design acceptance" (the phone width); Pillar F of `v3-plan.md`; and the comments of `site/` that name
Starlight. `docs/HANDOFF.md` records the state of the pull request, as AGENTS.md says.

**Migration status (2026-11-01).** [#713](https://github.com/matsumotory/ngx_mruby/pull/713)
removes the remaining Starlight layers. Its acceptance below passes at
390 px against the build of the base commit, and the phone pattern then
moves to 402 px with the root size of 4.4; the pull request quotes the
commits and the results.

**Acceptance.** Each item is measured on both versions and both
languages, on every page unless it says otherwise. The phone pattern is
402px wide in WebKit, changed from the earlier 390px baseline by this rebuild.

1. Every existing check passes: `npm test`, `npm run check`,
   `npm run check:v2`, `npm run check:browser`, `npm run check:contrast`,
   `npm run check:offline` and `npm run check:japanese-lines`, and
   `screenshots.mjs` runs. A check may change only the selectors by which
   it finds an element whose role is unchanged (`.sl-markdown-content` to
   the class of the content, `#starlight__search` to the id of the
   element where Pagefind's UI mounts, for example), never its thresholds, pages, widths, engines or themes;
   each check whose selectors changed is shown failing on a planted fault
   again, as section 6 asks of every check. The replacement passes this
   acceptance at 390 px, in a commit of its own. The commit after it moves
   the phone pattern to 402 px; it sets the root size of 4.4 for narrow
   screens, and `check-styles.mjs` then compares the type scale, the
   spacing steps and the radii in rem of that root as well as in px. That
   change moves what the sizes are measured against to the root; it does
   not widen a threshold.
2. The HTML says the same. A new script, `check-parity.mjs` (chosen here),
   reads the recorded base-commit build and the head build and fails on any difference that is not on its list of allowed
   ones. It compares the set of built files, the URLs of the sitemaps and
   the `hreflang` alternates of each; and for each page the attributes of
   `<html>` (`lang`, `dir`, `data-theme`, `data-has-sidebar`,
   `data-has-toc`), `<title>`, the description, the
   canonical URL, the three `hreflang` links, the Open Graph and Twitter
   tags, the h1, the level, id and text of each heading, the text of the
   content, the `href` of each of its links, the sequence of its elements
   without the heading-anchor wrappers, the element with `lang="en"` on
   the fallback pages and its notice, and the `data-pagefind-*`
   attributes. Allowed: the Starlight generator tag, class names and
   custom element names, hashed asset names, the `#theme-icons`
   template, and the sidebar's scroll script.
3. The layout is the same. For every page in the two patterns of "Site
   design acceptance" (1440 by 900 px in Chromium, 402 by 664 px in
   WebKit), light, and for the three pages of `screenshots.mjs` also dark,
   with the menu closed and open at 402 px and the search dialog open at
   1440 px: the
   boxes of the header items, the sidebar entries, the table of contents
   entries, the headings, paragraphs, list items, code blocks, tables,
   figures and footer links differ by at most 1 CSS px, and their computed
   `font-family`, `font-size`, `font-weight`, `line-height`, `color` and
   `background-color` are equal. The rebuild also folds the widths of
   `check-code-layout.mjs`, `check-home-interaction.mjs`,
   `check-copy-idle.mjs`, `screenshots.mjs` and
   `check-focus.mjs` into
   the two patterns of "Site design acceptance", replacing the earlier
   320/390/768/1440 px combinations. The plan had no tolerance for screenshots
   before; this one is chosen here. The screenshots of both builds go
   side by side into the workflow artifact for the review.
4. Search returns the same. `check-search-identifiers.mjs` passes, and a
   fixed list of queries returns the same URLs in the same
   order from both builds, on both versions and both languages. The list
   is the identifiers that check uses, and in Japanese the first h2 of
   each of `/ja/start/`, `/ja/guides/install/`, `/ja/reference/build/`,
   `/ja/concepts/request-phases/` and `/ja/guides/agent-proxy/` (one page
   of each kind of 3.1, and the v3 guide; chosen here).
5. Reading needs no JavaScript (`check-no-js.mjs`), and Lighthouse
   accessibility has no failed audit (`check-lighthouse.mjs`).

The change is meant to show nothing new, so the independent first reading
of "Site design acceptance" covers only the places where items 2 and 3
list a difference.

**Risks, and how each is checked.**

| Risk | How it is checked |
|---|---|
| Japanese search gets worse: Pagefind segments by `<html lang>`, so a page that loses `lang="ja"` or its `data-pagefind-*` attributes is indexed differently, and a changed UI option changes the results | items 2 and 4; Pagefind indexes as many HTML files per build as today (66 for v3 at 6bb35b241) |
| The fallback notice or its language goes missing: the generated reference under `/ja/` and every page under `/v2/ja/` still depend on it after step 5 | `check-japanese.mjs` (the `data-notice` of each fallback page, `hreflang`), `check-v2.mjs`, and item 2 (the `lang="en"` element and its notice) |
| The mobile menu breaks: the replacement must preserve the earlier popover behavior | `check-focus.mjs`, `check-home-interaction.mjs`, `check-styles.mjs` with the menu open in both engines, `check-no-js.mjs` (the menu opens through the `popover` attribute), and item 3 at 402 px |
| The v2 pages break: they build from another tree with another base and sidebar | `build-v2.mjs` and `check-v2.mjs` (banner, version links, search isolation) in the site workflow, `site-v2.yml` on `master`, and items 2 to 4 on `/v2/` |
| A rule of Starlight's base stylesheets that a page relies on is lost | item 3, and `check-styles.mjs` and `check-css.mjs` on the built CSS |
| A front matter field is dropped without notice | the strict schema of the collection, and item 2 |

**What is not decided.** Nothing is left to the owner. The choices of this
section that no source fixes are marked "chosen here" or given with their
reason: Expressive Code standalone instead of Astro's Shiki, Pagefind's
default UI kept, the fallback pages from `getStaticPaths` instead of
`i18n.fallback`, the sidebar scrolling to the current entry instead of
restoring its state, the file names, the flag name and the tolerance of
item 3 of the acceptance. A pull request may change any of them with its
reason, inside the acceptance above.

## 6. Implementation plan

Each step ends with checks that pass or fail on measured values. Each check
script is first shown to fail on a planted fault; once it exists,
`npm run check:ci` runs it, which the author of every pull request that
touches `site/` or `docs/` runs, and `site.yml` runs the checks that need
no browser on every push to `next`. Each step is one or
more pull requests to `next` (steps 6 and 7 also change `master`), reviewed
and merged as AGENTS.md describes; the last column says what the owner
reviews besides that.

| Step | Work | What it produces | Check | The owner reviews |
|---|---|---|---|---|
| 1 | Starlight pinned in `site/`, the generator, today's `docs/` rendered without design; `check_links.py` moved into `site/scripts/`; AGENTS.md updated: `site/` in the repository layout, and in "Build and test" the Node 22.12 toolchain, `npm ci`, `npm run build` and the checks | `site/`, `site.yml` with the build and the checks (no deployment), the built site as a workflow artifact | a fresh clone builds with `npm ci` and `npm run build`; every internal link of the built HTML resolves; every page has a title and the last-updated date of its source; a test page from `docs/ja/` is served under `/ja/` with `lang="ja"`, and the `<wbr>` in its h2 is an element of the built h2 (4.4); pages read with JavaScript off | nothing |
| 2 | `tokens.css` from the inherited tokens of 4.2 and the changes of 4.3, both palettes of 4.6, the type of 4.4, the spacing and radii of 4.5, Starlight's colors and Expressive Code's themes and frames set from the tokens; `contrast.py` moved into `site/scripts/`, reading `tokens.css`; the specimens of 4.12 | `tokens.css`, and the specimens: the home page and a reference page with one diagram and one sample, light and dark, at 390 by 664 and 1440 by 900 px, in Chromium and WebKit, one set per choice of 4.12, as screenshots and one contact sheet per set in the workflow artifact `specimens` of the `site` run; after the choice, the site builds only the chosen configuration | the contrast script passes for palette A (for both palettes while they were compared) and the code colors in both themes; computed font sizes equal the scale of each language; no `text-wrap: pretty` or `balance` in the built CSS, and no hex outside `tokens.css` and Expressive Code's stylesheet; every computed color a token value, code blocks included, the span colors of Expressive Code code colors, and no `is-terminal` frame (4.6); monospace only where item 2 of 4.3 puts it; no shadow, gradient or backdrop filter (item 5 of 4.3); margins, paddings, gaps and radii from the sets of 4.5; durations of 4.8; at most 90 characters per English body line at 1440 px; no external font URL in the built site, and the build succeeds with network access blocked after `npm ci` | the specimens of the workflow artifact, in a session: the four choices of 4.12 (decided on 2026-10-19) |
| 3 | home page with the example's test (3.3, item 8), header, footer, language and version links (4.10); the sample mechanism and the diagram mechanism of 3.5, with the request phases diagram | the home page; the first diagram, as the model for the others | the example's case passes in CI and the home page shows the files it compares, with their date; no benchmark image and no performance figure without its date and method (Q8); Chromium and WebKit screenshots at 320, 390 by 664 and 1440 by 900, light and dark; no horizontal scroll at 390 px; gutters of 20 px or more; the home page heading's line count (4.4); the right-edge measurement of 4.9 on Japanese blocks and the `text-wrap` check on English ones; Lighthouse accessibility with no failed audit on three page types in both languages; visible, uncovered focus; the shadow, gradient and backdrop check of item 5 of 4.3 with the search dialog and the menu open, in both engines; language links answer 200; no redirect for `Accept-Language: ja`; the generator stops on a sample whose file or case is missing; the diagram check fails on a missing file or line range and lists changed lines; the drawings hold no `<text>` element and no color outside the tokens; diagram labels are HTML text of 14 px or more at 390 and 1440 px; the generator stops on a diagram block whose keys differ from those of its drawing; the figure has `role="img"` and an `aria-label`, and the drawing is hidden from screen readers (3.5) | the definition (3.3, item 1) and the first diagram |
| 4 | Start; Guides with the samples of 3.5; Reference with the build diagram; Concepts with the phases, filter, async and lifetime diagrams; the agent proxy page with its three v3 diagrams and today's recipes, labeled as development content; Releases, Security, Contributing; the fixes of 2.2; `README.md` reduced to the definition, links and the branch table | the pages of 3.2 except the Japanese ones and `/v2/` | no broken relative link or anchor in `docs/` or the built site; every directive in the `ngx_command_t` tables of `src/` has a section in the directive reference; `mruby_output_filter` appears in `docs/` only in a removal note; the default gems listed in the docs equal the uncommented `conf.gem` lines of `build_config.rb`; every Ruby block in the docs compiles with the bundled mruby's `mrbc`; each `examples/<use>/` starts in CI and returns the output its README states; every sample on a page names a case that exists, and every use case of `docs/use_case/` is either a sample or marked untested with the reason of 3.5; every diagram names lines that exist; every v3 diagram and sample carries the development label | nothing |
| 5 | Japanese pages: every page written by hand translated, the generated reference in English under `/ja/` with a notice (Q2) | `docs/ja/` and the `/ja/` pages | every page written by hand except the handoff page has a file in `docs/ja/`, and every generated reference page and the handoff page under `/ja/` show the notice (Q2); `lang` and reciprocal absolute `hreflang` on every page; no space between Japanese and Latin characters in `docs/ja/` outside code and URLs; at most 40 characters per Japanese body line at 1440 px; line height 1.75 to 2.0; `keep-all` and `auto-phrase` only on `h2` and diagram labels; every h1 on one line at 390 px; no h1, `<title>`, sidebar entry, table-of-contents entry or heading `id` on `/ja/` contains the text `wbr` (4.4); the right-edge measurement on `/ja/` at 390 px in WebKit, with the h2 limit of 4.9; every diagram on `/ja/` takes its labels from `docs/ja/`, with the keys of the English block, and no label overflows its place at 390 and 1440 px | nothing |
| 6 | v2 under `/v2/` (Q4); `site-v2.yml` and `site-dispatch.yml` on `master` (5.3) | `/v2/` and its banner; the two workflows on `master` | no broken link under `/v2/`; the banner on every v2 page; v2 and v3 search results do not mix; the author's local `NGX_MRUBY_V2_TREE=DIR npm run check:ci` fails when a pull request to `master` breaks a `/v2/` link; `site-v2.yml` runs only on "Run workflow"; a merge into `master` that changes `docs/` starts a `site.yml` run on `next` (`gh run list --workflow site.yml --branch next --event workflow_dispatch`) | nothing |
| 7 | switch ngx.mruby.org: settings 1 and 2 of 5.3 in that order, then the pull request that adds the deploy job; on `master`, the text that says `gh-pages` holds the site or that the switch is a pull request to it, all from #568: the branch paragraph of `README.md`, and in `docs/DEVELOPMENT.md` the last sentence of promotion step 7 and the open questions "Who gives the go for the promotion and changes the repository settings in steps 2 and 3" and "Which version the site shows after the promotion"; the move of 5.2 added to "Promoting v3 to master"; Google Analytics removed (Q6), the verification file kept (Q5); Discussions turned on and linked from Contributing, the wiki turned off after the launch (Q9) | the live site at https://ngx.mruby.org/ | `https://ngx.mruby.org/` answers 200 with the deployed `index.html`; `http://` redirects to `https://`; `/googleba3435e4002729b6.html` answers 200 with its 54 bytes unchanged; no analytics script in the built site; the `github-pages` environment read back with `gh api` has custom branch policies, and its deployment branch policies list only `next`; the first deployment, and the one after a `docs/` change merged into `master`, come from `next` (`gh api repos/matsumotory/ngx_mruby/deployments?environment=github-pages`); Lighthouse on the live home page | the date of the switch; the owner changes settings 1 and 2 of 5.3 and the custom domain, and gives the go for the session to turn on Discussions and turn off the wiki with `gh api` |
| 8 | agent proxy how-to with `examples/agent-proxy/` (v3-plan step 7, part (e)); the samples of each planned feature of 3.5 as it merges | the how-to page and its samples | the example starts in CI and answers the requests of its README; each new sample names its case; Claude Code and Codex named only after both have run against the reference proxy; a session runs both before `v3.0.0-rc.1` (item 17 of section 7 of the v3 plan), after stating the keys, the models, the number of requests and the estimated cost and getting the owner's permission for that run (done on 2026-12-08 with the version of #945) | nothing |

Steps 1 to 7 are Pillar F's site work, which
[the v3 plan's step 6](./v3-plan.md#6-order-of-work-decided-2026-10-03-the-priority-paragraph-and-steps-2-4-7-and-8-amended-2026-10-04)
runs in parallel from its step 4. Step 2 comes before the pages of step 4,
because the tokens and the four choices of 4.12 change every page. That plan
tags `v3.0.0-beta.1` when the migration guide and the examples exist, and
`v3.0.0-rc.1` when the site and the examples are complete. The switch of
step 7 can come before rc.1, with v3 pages under the banner of 3.4.

After step 5, the site moves from Starlight to Astro alone
and components of the repository's own, as 5.4 describes (the
decision of 2026-11-01, section 7); 5.4 has its order and its acceptance.

Layer 1 of 5.4 was introduced in
[#708](https://github.com/matsumotory/ngx_mruby/pull/708) as an opt-in shell
beside Starlight. The final migration removes that temporary dual-shell
configuration: all routes use Astro and repository-owned components, with no
Starlight dependency or shell flag. Copied code retains its MIT attribution.
Acceptance compares a base-commit build with the head using identical v2
input, then checks browser behavior and layout in the two configured patterns.
The acceptance passes; #713 quotes the commits and the results.
The lockfile now has 417 package entries excluding the root, down from 466
in the migration base (49 fewer); this count is not a runtime performance claim.

## 7. Decisions (2026-10-15)

Each question of the first version of this proposal was decided on
2026-10-15. The tool of Q1 was replaced on 2026-11-01 (the last entry of
this section).

- **Q1. Tool and place.** Starlight in `site/` on `next`, built and deployed
  from `next` (5.1, 5.2), as recommended. The place stands; the tool was
  replaced on 2026-11-01 (5.4). Step 7 replaces the text on
  `master` that prepares the switch as a pull request to `gh-pages`.
- **Q2. Japanese.** Every page written by hand is translated into Japanese;
  the reference generated from `src/` stays in English under `/ja/` with a
  notice. The handoff page follows the same policy:
  `/ja/contributing/handoff/`
  shows the English text of `docs/HANDOFF.md` with a Japanese notice, as
  the generated reference does.
- **Q3. A live example on the home page.** No live endpoint: the home page
  shows the example that CI compares and its response, with the date of
  the last change to those files (3.3, item 8), as recommended. No live
  endpoint is still the rule; the home page shows no example now (3.3,
  item 8).
- **Q4. URLs before v3.0.0.** 2.x under `/v2/` and 3.x at unprefixed paths,
  with the development banner of 3.4 from the launch, as recommended.
- **Q5. The Google verification file.** Kept in `site/public/`, as
  recommended.
- **Q6. Analytics.** The site launches without analytics, as recommended.
- **Q7. Accent, type and how cyber.** Not one of the offered options. The
  design starts from the design of the owner's corporate site and the
  owner's product landing page, and tunes the colors and the atmosphere
  towards cyber; the owner's profile site is a third reference. Section 4
  derives the design from the three sites. The means of 4.3 (the teal
  accent, the dark theme rules, monospace for code and numbers, the opaque
  header, no shadows, gradients or entrance animation) are chosen here; they
  were chosen, with the other choices of 4.12, on the specimens of
  step 2 on 2026-10-19 (below).
- **Q8. The 2014 benchmark.** Removed with the TechEmpower link; performance
  appears only as perf lane measurements with their date and method, as
  recommended.
- **Q9. Discussions and the wiki.** Discussions on, the wiki off after the
  launch, as recommended.
- **Q10. The introduction video.** No place for it until it exists, as
  recommended.
- **Q11. A comparison with njs and OpenResty.** Not the recommendation: there
  is no comparison page. It is removed from the site map (3.2) and the
  writing plan (3.3).

Section 3.5 plans diagrams and samples, especially for v3 content.

The specimens of #607 establish palette A, Geist Mono, 12px code-block
radii and the visual treatment of 4.3. Review uses the workflow artifact;
images are not committed or attached to pull requests (4.12).

The definition and request-phase diagram reviewed in #617 use the term
"network I/O" (ネットワークのI/O in Japanese). Source lines appear below
the diagram caption as a lead line and one item per file at 14px, so the
Japanese caption remains readable at narrow widths (3.5).

The 2026-11-01 design uses Astro with repository-owned components in
`site/` on `next`. Section 5.4 describes the replacements and acceptance.
The replacement is one PR after step 5, including the 402px mobile pattern.

The index pages expose development practices in a strip below the hero:
test, nginx-tests, valgrind-nightly, CodeQL, zizmor, OpenSSF Best Practices
and the license. The release belongs in the hero status and the star
count in the GitHub header link. These make concrete practices assessable;
the strip carries no aggregate score (4.10).

The other version's documentation is linked in the footer. The header
holds section links, search, language, theme and GitHub with its star count.
The home heading occupies one line at the PC pattern and two at the mobile
pattern in both languages; 4.4 specifies its responsive sizing.

On 2026-11-01, step 5 added Japanese sources for Contributing, Development,
the test guide, the release-note guide, Security and the trust boundary.
The handoff page stays in English with a Japanese notice (Q2). On these pages, `check-japanese-lines.mjs`
(Noto Sans JP, Chromium and WebKit, 320, 390, 1000 and 1440 px) and
`check-styles.mjs` (both engines, light and dark) pass. `NOTES_ONLY` is
empty since #970: the release notes of 2.7.1 to 2.7.4 and 3.0.0 are
checked like every other Japanese page, and they pass. #970 rewrote the Japanese headings
of v2.7.1, v2.7.4 and v3.0.0 that left one or two characters on their last
line, and [#969](https://github.com/matsumotory/ngx_mruby/pull/969) makes
the same change on `master`. The 2.x release notes under `/ja/` are built
from the files of `next` and those under `/v2/ja/` from the files of
`master`; `docs/releases/v2.7.1.ja.md` and `docs/releases/v2.7.4.ja.md` are
the same bytes on both branches, and a change to them goes into a pull
request to each branch.

The homepage separates planned v3 uses from working features while keeping
the routing trial. Its planned-use section describes MCP policy and client
profiles, model API fallback, AI crawler requests, and cache and telemetry
hooks, with development status on each item. The bilingual edge-control
guide and [proposal](edge-control.md) define boundaries and acceptance.
The MCP uses are grouped as protecting, adapting, and guiding/observing; the
user's AI and the domain backend keep orchestration and the meaning of the
data. The examples name no product or deployment.

The terminology follows standards, papers, and protocol and gateway
documentation, with sources in the glossary.
The component in front of model APIs, MCP servers and agents is the AI
gateway, and its MCP part the MCP gateway. Traffic is named by kind: model
API traffic, MCP traffic, A2A traffic, requests from AI crawlers and agents
to a site, and the telemetry of the log handler. AI traffic is written only
where a page needs one term for several kinds, with its scope defined at
its first use, and LLM only for text language models. [The
glossary](../glossary.md) holds the terms with their sources.

Japanese text writes AIゲートウェイ, MCPゲートウェイ, AIアプリケーション,
エージェント, モデル, モデルAPI, リクエスト, AIクローラー and ボット in
katakana, keeps identifiers (MCP, A2A, API, log handler, JSON field names
such as `model`) in English, and names Messages API and Responses API in
full; [用語集](../ja/glossary.md) holds the rule. The home heading is
"AIアプリケーションの認証と転送をRubyで制御する。", or "Authenticate and
route AI applications with Ruby." The paragraph below defines AI applications.

The hero groups its heading, description, action and status in one column
beside the logo. The heading and description are 16px apart. The status
uses separate lines for the development version and stable documentation
with its release badge. The action "ユースケースを見る" ("See the use
cases") links to the use-case section; the routing example and guide keep
their links in their own sections. The footer groups documentation,
project and language links, identifies the project lead, and includes the
documents index and last-updated date as metadata (4.10).

## Appendix A. Where comparable projects put things

Read on 2026-10-04. These are facts about what each site contains, not
design references.

| Site | Languages | Install | Documentation | Releases | Security | Community | Doc versions |
|---|---|---|---|---|---|---|---|
| [nginx.org](https://nginx.org/en/docs/) | English, Russian (`/en/`, `/ru/`) | install page, Linux packages | Introduction, How-To, Development, Modules reference | news, CHANGES per version line | `security_advisories.html`; reporting through SECURITY.md on GitHub | community page, forum | one; each directive says the version it appeared in |
| [njs](https://nginx.org/en/docs/njs/) | English, Russian | `njs/install.html` | Getting started, Reference, Project | `njs/changes.html` | `njs/security.html` with a threat model: JavaScript code is trusted like `nginx.conf` | shared with nginx.org | one; per directive |
| [mruby.org](https://mruby.org/) | English (`/ja/` answers 404) | `/downloads/` | `/docs/`, API docs from YARD | an article per release | none on the site; SECURITY.md on GitHub | Team, Libraries | one |
| [openresty.org](https://openresty.org/en/) | English, Chinese (`/en/`, `/cn/`, `hreflang`) | installation and download pages | no documentation section; components link to GitHub READMEs | changes, announcements, upgrading | none found | community page, forum | no switch |
| [caddyserver.com](https://caddyserver.com/docs/) | English | `/docs/install`, `/download` | Get Caddy, Tutorials, Reference, Articles, Developers | GitHub releases | none on the site; SECURITY.md on GitHub | forum | one |
| [envoyproxy.io](https://www.envoyproxy.io/docs) | English | Getting Started in the docs | nine sections, from About the documentation to Version history | GitHub releases, Version history | from the community page to GitHub | community page | one URL per patch version; "latest" is the development version |
| [doc.traefik.io](https://doc.traefik.io/traefik/) | English | Getting Started, Setup | thirteen groups, several named by verbs (Expose, Secure, Observe) | support periods per minor version | a Security page under Contributing | forum, plugin catalog | one URL per minor version, with a menu |

On their home pages, Envoy describes itself for cloud native and AI native
applications, including LLM streams and agent traffic, and Traefik's
headline names agents. nginx 1.31.5 added `ngx_http_json_module`, which
extracts values from a JSON document held in a variable (nginx.org news,
2026-09-02).

## Appendix B. Static site tools compared

Read on 2026-10-04 from each tool's documentation, source repository and
package registry. Package counts come from `npm install --package-lock-only
--ignore-scripts`; nothing was built.

| Tool | Status on 2026-10-04 | Languages | Versions | Local search | Without JavaScript | Packages |
|---|---|---|---|---|---|---|
| Astro + Starlight | Starlight 0.42.5, Astro 7.3.5; six Starlight minors and two Astro majors in twelve months | built in, Japanese UI strings, fallback | community plugin in early development | Pagefind, one index per language | readable; theme and pickers need scripts | 376 (259 required) |
| Hugo + Hextra | Hugo 0.167.0 (41 releases in twelve months), Hextra 0.13.0 | built in, Hextra ships `i18n/ja.yaml` | Hugo versions dimension since 0.153.0; no switch in Hextra | FlexSearch, CDN by default; or Pagefind | static HTML | one 21 MB binary |
| Docusaurus | 3.10.2, last of 3.x before v4 | built in, one app per language | built in | community plugins only | single-page application | 1,275 |
| VitePress | 1.6.4 of 2025-08-05; v2 in alpha | built in | none | MiniSearch, no Japanese splitting | single-page application | 173 |
| MkDocs + Material | Material in maintenance mode since 2025-11-05 | one project per language | `mike` commits to `gh-pages` | lunr | static HTML | Python |
| Jekyll on GitHub Pages | Jekyll 3.10.0, `github-pages` gem of 2024-08-06 | none | none | theme dependent | static HTML | Ruby gems |
| Next.js static export | 16.3.8; 86 stable releases in twelve months | by hand; no locale detection in export | none | none built in | hydrated React | 54 alone, 482 with Nextra |

Further facts behind section 5: Starlight's `docsLoader` reads only
`src/content/docs`, and `collection.ts` relies on that folder for
last-updated dates and language detection; Starlight's language picker
navigates by script (`LanguageSelect.astro`) and its light theme needs the
script of `ThemeProvider.astro`; Shiki ships `nginx`, `ruby` and
`shellsession` grammars; Hugo module mounts accept an absolute `source`;
Hextra's documented workflow also installs Go, Dart Sass and Node.js.

Behind 4.3, 4.4 and 4.6, at Starlight 2d37fd6e8: `PageTitle.astro` renders
`<h1 id={PAGE_TITLE_ID}>{Astro.locals.starlightRoute.entry.data.title}</h1>`,
an expression that Astro escapes; `Search.astro` gives the search dialog
`box-shadow: var(--sl-shadow-lg)` and its `dialog::backdrop`
`backdrop-filter: blur(0.25rem)` (lines 223 and 229 to 232). Code blocks go
through Expressive Code (`astro-expressive-code` ^0.44.0 in
`package.json`), with the default themes `starlight-dark` and
`starlight-light`. On starlight.astro.build/getting-started/ on 2026-10-04,
its stylesheet `ec.v4551.css` held 37 distinct hex colors, each highlighted
span carried its colors as hex in a `style` attribute
(`--0:#82AAFF;--1:#3B61B0`, one variable per theme), and nine blocks
rendered as `frame is-terminal`. `minSyntaxHighlightingColorContrast`
defaults to 5.5. `useStarlightUiThemeColors` defaults to `false` once
`themes` is set; with it, `theming.ts` draws the frame with `--sl-color-*`
variables, but the border with a `color-mix()` with transparency, the
scrollbars and text markers with translucent hex, and the active tab with
an accent line, which the style settings `frames.editorTabBarBackground`,
`frames.editorActiveTabBackground` and
`frames.editorActiveTabIndicatorTopColor` override. The frames plugin draws
a terminal only for `frame` `terminal`, or `auto` with a shell language
(`@expressive-code/plugin-frames` 0.44.2, `src/index.ts` line 140), and
`defaultProps` sets a prop for every block. Starlight sets the radius to 0,
the border to 1 px and the frame shadow to `none` (`preprocessor.ts` lines
92 and 93, `theming.ts` line 94). Themes load from JSON with
`ExpressiveCodeTheme.fromJSONString`. GitHub's Markdown API renders
`## 設定を<wbr>読み込む` as an h2 without the `<wbr>` and without showing it.

Behind 5.3: the `actions/deploy-pages` README (Security considerations)
says in item 4, "If your Pages site is using a source branch, the
deployment must originate from this source branch unless your environment
is protected in which case the environment protection rules take
precedence over the source branch rule", and in item 5, with GitHub Actions
as the source, "we highly recommend you also protect your environment (we
will configure it by default for you)". GitHub's "Events that trigger
workflows" runs a `repository_dispatch` with `GITHUB_REF` set to the
default branch, "only if the workflow file exists on the default branch",
and a `workflow_dispatch` on the "Branch or tag that received dispatch"; it
says "Once a workflow has run at least once, you can dispatch it against
any branch or tag via the GitHub API or GitHub CLI", while its note and the
page on running a workflow manually say that the workflow must be in the
default branch. With the `GITHUB_TOKEN`, "workflow_dispatch and
repository_dispatch events always create workflow runs" (triggering a
workflow from a workflow). The REST endpoint "Create a workflow dispatch
event" needs the "Actions" repository permission (write), and
`gh workflow run --ref` names the ref "which contains the version of the
workflow file you'd like to run".

## Appendix C. Evidence for the visual rules

"Checked" means the statement used here was compared with the original
text; "summary" means it comes from a survey summary not compared with the
original.

| Rule | Owner's practice | Source | Status |
|---|---|---|---|
| Text 4.5:1, non-text 3:1 | measured on the owner's sites | WCAG 2.2, 1.4.3 and 1.4.11 | checked, 2026-10-04 |
| Ratios compared unrounded | | WCAG 2.2, Understanding 1.4.3 | checked, 2026-10-04 |
| Links underlined | | WCAG 2.2, 1.4.1 | checked |
| Reflow at 320 px, tables and diagrams excepted | | WCAG 2.2, 1.4.10, note 2 | checked, 2026-10-04 |
| Text spacing, 200% text | | WCAG 2.2, 1.4.12 and 1.4.4 | checked, 2026-10-04 |
| Not justified | | WCAG 2.2, 1.4.8 (AAA; note 1 asks for a mechanism, not these values) | checked, 2026-10-04 |
| Targets 24 px; focus not covered | | WCAG 2.2, 2.5.8 and 2.4.11 | checked, 2026-10-04 |
| Header buttons 44 by 44 | yes | Apple Human Interface Guidelines, Accessibility | summary |
| Motion from interaction can be turned off | no blur-in entrance, no fade over a second, no entrance animation on every element, no `transition: all`, no animation of `top`, `left`, `width` or `height`; about five entrance animations per page allowed, of 0.5 s, moving only `translateY` and `opacity` | WCAG 2.2, 2.3.3 | level checked; text summary |
| Language of page and parts; `hreflang` | | WCAG 2.2, 3.1.1, 3.1.2; W3C; Google Search Central | checked |
| About 40 Japanese characters per line | 720 px columns | JLREQ 2.4.2 (a guide for books, an upper limit, not an optimum); w3c/jlreq-d drafts | checked |
| Japanese line gap | | JLREQ 2.4.2, notes 3, 4 and 6 | checked |
| English measure 45 to 90, up to 75 | | U.S. Web Design System; GOV.UK Design System | checked |
| Body 16 px, nothing below 14 px; 4.5:1 at every size | | Digital Agency design system | summary |
| Gothic legible at smaller sizes than Mincho | | Sagawa and Kurakata 2013 | summary |
| No uppercase labels | yes | Tinker 1963 | summary |
| Heading spacing by proximity | | Wertheimer 1923; Digital Agency | checked |
| Spacing in multiples of an 8 px unit | | Digital Agency design system, spacing | checked, 2026-10-04 |
| Gutters of 16 px narrow and 32 px from desktop | | U.S. Web Design System, layout grid | checked, 2026-10-04 |
| Spacing that grows at 640 px, 20 to 30 px | | GOV.UK Design System, spacing | checked, 2026-10-04 |
| Type steps of a ratio of about 1.2; Japanese headings smaller than English, line height 1.3 to 1.4; home page heading at most two lines on desktop and three on phones | yes | no study found | |
| Sizes follow roles, not a fixed number of steps | | Material Design 3, typography | summary |
| `word-break: auto-phrase` only in Chromium | | MDN browser compatibility data | checked, 2026-10-04 |
| Light default, dark option | | Buchner and Baumgartner 2007; Piepenbrock et al. 2013; Budiu 2020 | checked |
| Dark background not pure black | | Material Design 2, dark theme | summary |
| Durations of 200 ms or less | | Material Design 3, easing and duration | summary |
| No `text-wrap: pretty` or `balance`; check in WebKit too | yes | WebKit blog; MDN | checked |
| Body wraps by character, phrases only in titles and section headings | yes | JLREQ: equal line lengths are the norm | checked |
| Japanese face first on Japanese pages | yes | no study found | |
| Table of contents moves into the content on narrow screens | | Nielsen Norman Group, 2023-10-06 | checked |
| In-page navigation for long pages | | U.S. Web Design System | checked |
| Two-language toggle at the top right, in the header | | U.S. Web Design System; the Digital Agency language selector (2025-01-09) puts it into the menu instead | checked |
| Cut-off content signals horizontal scrolling | | Nielsen Norman Group, 2017 and 2018 | checked |
| No shadows on bordered cards, no nested cards, no translucent panels | yes | Tuch et al. 2012; Reinecke et al. 2013 (complexity in general) | summary |
| No hover effects on surfaces that cannot be clicked | yes | no study found | |
| Tokens only; a fixed set of radii | yes | no study found | |
| No em dash, emoji, decorative symbols, purple-to-blue gradients, glows, framework grays | yes | no study found | |
| Even color steps | | Ottosson, OKLab | summary |

## Appendix D. Sources

Read on 2026-10-04 unless another date is given.

Standards and design systems:

- W3C, Web Content Accessibility Guidelines 2.2, Recommendation 12 December
  2024: https://www.w3.org/TR/WCAG22/ ; Understanding SC 1.4.3, Contrast
  (Minimum): https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html
- W3C, Requirements for Japanese Text Layout (JLREQ), 2020-08-11:
  https://www.w3.org/TR/jlreq/ ; working drafts:
  https://github.com/w3c/jlreq-d (2026-09-29)
- W3C, Declaring language in HTML:
  https://www.w3.org/International/questions/qa-html-language-declarations ;
  Indicating the language of a link destination:
  https://www.w3.org/International/questions/qa-link-lang
- Google Search Central, Tell Google about localized versions of your page:
  https://developers.google.com/search/docs/specialty/international/localized-versions
- Digital Agency design system (2026-09-29 and 2026-09-30): typography
  https://design.digital.go.jp/dads/foundations/typography/ , spacing
  https://design.digital.go.jp/dads/foundations/spacing/ , color
  accessibility https://design.digital.go.jp/dads/foundations/color/accessibility/
- U.S. Web Design System: typography
  https://designsystem.digital.gov/components/typography/ , layout grid
  https://designsystem.digital.gov/utilities/layout-grid/ , in-page
  navigation https://designsystem.digital.gov/components/in-page-navigation/ ,
  select between two languages
  https://designsystem.digital.gov/patterns/select-a-language/two-languages/
- GOV.UK Design System, layout: https://design-system.service.gov.uk/styles/layout/ ;
  spacing: https://design-system.service.gov.uk/styles/spacing/
- Material Design 2, dark theme:
  https://m2.material.io/design/color/dark-theme.html (2026-09-29)
- Material Design 3, typography and easing and duration (summaries, not
  compared with the original): https://m3.material.io/styles/typography/overview ,
  https://m3.material.io/styles/motion/easing-and-duration
- Apple, Human Interface Guidelines, Accessibility (summary; the page did
  not render without JavaScript):
  https://developer.apple.com/design/human-interface-guidelines/accessibility
- MDN, word-break: https://developer.mozilla.org/en-US/docs/Web/CSS/word-break ;
  its compatibility data:
  https://github.com/mdn/browser-compat-data/blob/main/css/properties/word-break.json
- GitHub logo guidelines: https://brand.github.com/foundations/logo (2026-09-30)

Research:

- Buchner, A. and Baumgartner, N. (2007). Text-background polarity affects
  performance irrespective of ambient illumination and colour contrast.
  Ergonomics 50(7), 1036-1063.
- Piepenbrock, C. et al. (2013). Positive display polarity is advantageous
  for both younger and older adults. Ergonomics 56(7), 1116-1124.
- Budiu, R. (2020-02-02). Dark Mode vs. Light Mode: Which Is Better?
  Nielsen Norman Group.
- Sagawa, K. and Kurakata, K. (2013). 高齢者でも読める文字サイズはどのように決定できるか
  (how to determine a character size that older adults can read).
  Synthesiology 6(1), 33-44.
- Tinker, M. A. (1963). Legibility of Print. Iowa State University Press.
- Wertheimer, M. (1923). Untersuchungen zur Lehre von der Gestalt II.
  Psychologische Forschung 4, 301-350.
- Tuch, A. N. et al. (2012). The role of visual complexity and
  prototypicality regarding first impression of websites. International
  Journal of Human-Computer Studies 70(11), 794-811.
- Reinecke, K. et al. (2013). Predicting users' first impressions of website
  aesthetics with a quantification of perceived visual complexity and
  colorfulness. CHI 2013.
- Nielsen Norman Group: Table of Contents: The Ultimate Design Guide
  (2023-10-06), https://www.nngroup.com/articles/table-of-contents/ ; Mobile
  Tables (Schade, 2017); Carousels on Mobile Devices (Budiu, 2018).
- WebKit, Better typography with text-wrap pretty:
  https://webkit.org/blog/16547/better-typography-with-text-wrap-pretty/ ;
  MDN, text-wrap-style:
  https://developer.mozilla.org/en-US/docs/Web/CSS/text-wrap-style
- Ottosson, B. A perceptual color space for image processing:
  https://bottosson.github.io/posts/oklab/

Tools and hosting:

- Starlight: https://starlight.astro.build/guides/i18n/ ,
  https://starlight.astro.build/guides/site-search/ ,
  https://starlight.astro.build/reference/frontmatter/ ,
  https://starlight.astro.build/guides/customization/ ; source
  https://github.com/withastro/starlight at `main` 2d37fd6e8, under
  `packages/starlight/src/`: `loaders.ts`, `utils/collection.ts`,
  `style/props.css`, `style/asides.css`, `user-components/Badge.astro`,
  `components/ThemeProvider.astro`, `components/LanguageSelect.astro`,
  `components/Banner.astro`, `components/PageTitle.astro`,
  `components/Search.astro`, `integrations/expressive-code/theming.ts` and
  `preprocessor.ts`; `packages/starlight/package.json`; and
  `packages/starlight/CHANGELOG.md` line 327. Configuration reference
  (`expressiveCode`): https://starlight.astro.build/reference/configuration/ ;
  the rendered page https://starlight.astro.build/getting-started/ and its
  stylesheet `ec.v4551.css`
- Expressive Code: frames https://expressive-code.com/key-features/frames/ ,
  configuration https://expressive-code.com/reference/configuration/ ,
  style overrides https://expressive-code.com/reference/style-overrides/ ,
  themes https://expressive-code.com/guides/themes/ ; source
  https://github.com/expressive-code/expressive-code ,
  `packages/@expressive-code/plugin-frames/src/index.ts` at the tag
  `@expressive-code/plugin-frames@0.44.2`
- starlight-versions: README ("still in early development")
  https://github.com/HiDeoo/starlight-versions ; folder-based versioning
  https://starlight-versions.vercel.app/guides/about-versioning/
- Pagefind, multilingual search: https://pagefind.app/docs/multilingual/
- Astro on GitHub Pages: https://docs.astro.build/en/guides/deploy/github/
- Hugo: https://gohugo.io/configuration/module/ ,
  https://gohugo.io/content-management/multilingual/ ,
  https://gohugo.io/host-and-deploy/host-on-github-pages/ ; Hextra:
  https://imfing.github.io/hextra/docs/ , https://github.com/imfing/hextra
- Docusaurus: https://docusaurus.io/docs/versioning ,
  https://docusaurus.io/docs/search , https://docusaurus.io/blog/releases/3.10
- VitePress: https://vitepress.dev/reference/default-theme-search
- Material for MkDocs, Zensical announcement (2025-11-05):
  https://squidfunk.github.io/mkdocs-material/blog/2025/11/05/zensical/
- GitHub Pages: https://pages.github.com/versions.json ; managing a custom
  domain:
  https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/managing-a-custom-domain-for-your-github-pages-site ;
  publishing source:
  https://docs.github.com/en/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-your-github-pages-site
- actions/deploy-pages v5.0.1: https://github.com/actions/deploy-pages
  (`action.yml`; README, Security Considerations, at `main` 368f825)
- GitHub Actions: events that trigger workflows
  https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows ;
  triggering a workflow from a workflow
  https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow ;
  manually running a workflow
  https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow ;
  REST endpoints for workflows (create a workflow dispatch event)
  https://docs.github.com/en/rest/actions/workflows ; `gh workflow run`
  https://cli.github.com/manual/gh_workflow_run
- GitHub REST endpoint for Markdown, used to render a heading with `<wbr>`
  as GitHub does: https://docs.github.com/en/rest/markdown/markdown
- Next.js static exports: https://nextjs.org/docs/app/guides/static-exports
- Fontsource `@fontsource-variable/inter` 5.3.0,
  `@fontsource-variable/noto-sans-jp` 5.3.1,
  `@fontsource-variable/geist-mono` 5.3.0 and
  `@fontsource-variable/jetbrains-mono` 5.3.0, license OFL-1.1 (`npm view`,
  2026-10-15)
- Mermaid, theming (2026-10-15): https://mermaid.js.org/config/theming.html ,
  read as its source `packages/mermaid/src/docs/config/theming.md` on the
  `develop` branch of https://github.com/mermaid-js/mermaid
- `rehype-mermaid` 3.0.0 and `astro-mermaid` 2.1.0, their READMEs and
  dependencies (`npm view`, 2026-10-15)
- GitHub Docs (2026-10-15): creating diagrams
  https://docs.github.com/en/get-started/writing-on-github/working-with-advanced-formatting/creating-diagrams ;
  quickstart for writing on GitHub, "Adding an image to suit your visitors"
  (`<picture>` with `prefers-color-scheme`):
  https://docs.github.com/en/get-started/writing-on-github/getting-started-with-writing-and-formatting-on-github/quickstart-for-writing-on-github
- Google Analytics, end of Universal Analytics:
  https://support.google.com/analytics/answer/11583528

The owner's sites (2026-10-15):

- The source of the owner's corporate site, the owner's product landing
  page and the owner's profile site: the heads of their private
  repositories on 2026-10-15, read for 4.1 and 4.2 (token files,
  stylesheets, components, design system documents, the brand document,
  the Japanese typography checklist, the rules for procedure pages and the
  design notes). This document names no path in them.
- The profile site's published pages: https://research.matsumoto-r.jp/ and
  https://research.matsumoto-r.jp/en/ , with the stylesheets that their
  HTML links under `/_astro/`. The two other sites answered with a sign-in
  page and with 401 that day.

Read on 2026-12-07 for "Code, identifiers and lists that read the same on
a phone" in section 4: the sources listed there (CSS Text 3, JLREQ 3.1.7,
3.1.8, 3.1.10 and 3.2.6, UAX #14, WCAG 2.2 Understanding 1.4.8, 1.4.10,
2.4.4, 2.4.9 and 3.2.3, the HTML Standard on `hreflang`, the Digital Agency
design system's typography and table, the GOV.UK Frontend table mixin,
spacing, tag and Add links, the U.S. Web Design System's table, collection
and side navigation, Nielsen Norman Group on alphabetical sorting,
Expressive Code's Word Wrap, PEP 8, Practical Typography's Tables, MDN on
`container-type` and `font-variant-numeric`).

This repository: the files linked above, `gh-pages` at 59c923a
(`index.html`, `googleba3435e4002729b6.html`, `git ls-tree -r -l`), the
`ngx_command_t` tables of `src/` at ec227408d, `README.md` and
`docs/DEVELOPMENT.md` on `master` at b3df70fb6, `src/`, `config.in`,
`Makefile.in`, `build.sh`, `build_config.rb`, `docs/use_case/` and `test/`
on `next` at 73fc9098f for 3.5, and the GitHub API for the
Pages settings, the environments and the default branch
(`gh api repos/matsumotory/ngx_mruby/pages`, `.../environments`,
`repos/matsumotory/ngx_mruby`).

## Appendix E. Documentation files on `next`

| File | Lines | What it holds |
|---|---|---|
| [README.md](../../README.md) | 124 | badges, links to `tree/master/docs`, the branch table, a tagline, two samples, the 2014 benchmark, a paper abstract |
| [docs/README.md](../README.md) | 76 | a copy of the 2018 wiki home page, "Welcome to ngx_mruby Wiki", with a Travis badge |
| [docs/install](../install/README.md) | 521 | a Docker trial on a 2019 image; the build from source, with nginx 1.15.6 and OpenSSL 1.0.2g in the examples |
| [docs/directives](../directives/README.md) | 509 | the directive reference |
| [docs/class_and_method](../class_and_method/README.md) | 1,641 | the Ruby API reference |
| [docs/use_case](../use_case/README.md) | 311 | seven examples, three external articles |
| [docs/test](../test/README.md) | 1,066 | the test harness, sanitizers, mock LLM upstream, soak test, callgrind comparison; starts without a heading |
| [docs/DEVELOPMENT.md](../DEVELOPMENT.md) | 88 | Vagrant on Ubuntu 18.04, subtree updates |
| [SECURITY.md](../../SECURITY.md) | 56 | supported versions, private reporting |

### Rebrand family iteration, 2026-10-29

This iteration gave HTTP and stream different inset colors, with a
stronger v3 LLM proxy variant. The feature marks under
`site/public/brand/` keep those colors where the diagrams still use them;
the rebrand made the flat C mark the identity of the site
(`site/DESIGN.md`). Names and availability text accompany every feature
mark; color never carries the distinction alone.

The documentation scope was set as well: the v2.7 pages describe the current
behavior in full, and the v3 pages are written from the implementation and
capabilities that v3 is to complete. The agent-proxy guide therefore states the completed v3 target while labeling
current recipes and planned capabilities. The same status table is exported
as Markdown, and the JSON index defines implemented/planned/under-design.
Undecided details remain undecided; new art makes no performance claim.


### Local surface and mobile-spacing iteration, 2026-10-29

The copper-edged button, the silver panel edge and the mobile spacing of
the runtime panel that this iteration introduced are replaced by the
rebrand (`site/DESIGN.md`); the git history of this file keeps the text.

### Remove decorative start-edge stripes, 2026-10-30

The decorative vertical line beside diagrams was removed.
The homepage runtime container now uses an even thin neutral frame, with
nesting and surface contrast identifying nginx and the embedded VM. The
roadmap note has no accent rail or compensating left padding. Documentation
quotes/asides already use uniform frames; code-pane edges and diagram
connectors convey boundaries/relationships and are retained. This changes
presentation only, not the execution model or machine-readable source.

### v3 use-case homepage, 2026-10-30

The homepage of 2026-10-30 had v3 as the main subject, concrete first-user use cases,
large diagrams and less introductory text; stable v2 kept a clear secondary
entry. The same revision permitted metal reflections, depth and motion on
this homepage; the rebrand replaced them with the flat design of
`site/DESIGN.md`, so no page has a gradient or a shadow. Decorative
start-edge vertical rails remain prohibited.

`HomeV3.astro` composes the English/Japanese overview. `AgentFlow.astro` shows
actual tested model routing to configured LLM upstreams; selecting a fixture
model highlights that route without sending a request. Its finite
movement is user-triggered and absent under reduced motion. It never implies
API format conversion. `McpUseCase.astro` labels the document-service routing
as an unverified use-case design and links to the canonical bilingual guide.
`TryPath.astro` leads to source-built trial/edit/check steps and Linux integration.
The representative sample is read from the existing agent-proxy test files;
its complete configuration remains available in an expandable code block.

The owner's subsequent feedback requires a unified composition: the page
background, large planes, light direction, spacing, color and motion must work
together, not as isolated parts. After #669,
the owner also rejected the opening as a landing page: the audience, problem,
use and benefit were fragmented, and implementation labels dominated the figure.

The landing page therefore starts with developers using several LLM APIs and
the purpose of managing their routes and provider keys at one proxy. It defines
ngx_mruby as a module running Ruby inside nginx, rather than a ready-made hosted
product. The reading order is purpose and development status, a request-to-rule-
to-API diagram, the source-built Hello trial, then the real routing code. The
trial explicitly bridges Hello to the model-routing guide. MCP remains a
secondary, unverified architecture candidate, followed by planned capabilities,
HTTP/TCP examples and stable-version/reference entries. Technical fixture names
are available in a disclosure, not the main diagram labels. The real Ruby
handler is visible; checked mock output and the full configuration are
expandable with their original code and copy controls intact.

The routing steps stand on the page without a nested nginx enclosure or
Ruby card. Visual review must include a first-time
reader explaining the product, audience, benefit and next step; color checks
alone cannot establish that the landing page works.

Text shadows, backdrop filters, decorative left rails and permanent
animation remain prohibited. The checks preserve tokens, contrast, focus,
font, wrapping and reduced motion.
The finite route indication (180 ms per step, the entry of 2026-10-31) is user-triggered and does not imply a live
network request. Visual review must assess whole-page cohesion separately from
a passing mechanical check; this design is an iteration, not an owner acceptance.
Photos remain private references and are not committed. No benchmark result,
MCP conformance, formal v3 release or completed planned API is claimed.

### Shared homepage layout

This layout records the earlier iteration. The
[current homepage direction](#homepage-direction-adopted-on-2026-12-08)
and the site design define the shared layout for the rebuild.

The hero, section headings, examples, use-case groups, documentation links
and footer share the 1032 px outer container and its left axis. Prose uses
`--measure` inside that container. The Japanese hero uses its existing text
column beside the logo without a second width limit. The English hero uses
68ch: wider than ordinary prose, while its rendered lines stay within the
90-character limit of 4.4. A common `home-copy` stack sets paragraph spacing
for both roles. Consecutive
explanatory paragraphs stay in one column; independent articles can share a
row. The diagram and standalone commands use the outer width because their
code and relationships need room. These roles do not change the typography tokens.

Section gaps are larger than the gaps between related groups, and those are
larger than paragraph gaps. Heading-to-description spacing comes from the
same stack, not from separate rules for each section. `home-v3.css` owns the
homepage composition, including the file labels of expanded integration
samples; it does not layer corrections over an earlier homepage stylesheet.

The local trial reads from prerequisites to startup commands, then the request,
its expected JSON response and the edit/check instructions. The commands and
response come directly from the runnable example. These are successive
operations, so they stack on desktop as well as mobile. The four
final documentation destinations are a compact list. The footer retains the
shared container, group structure and boundaries of 4.10.

Judge the complete page and screenshots across section boundaries at both
supported viewports. Equal numeric gaps, successful line-end checks or the
appearance of one isolated section do not establish a coherent reading order.

### Reading the planned use cases

The lower homepage keeps each use case's heading, status, explanation and
source link together. Two complete articles share a desktop row; mobile
uses one column in the same DOM order. A narrow heading-only column does
not extend beside a long explanation. Each explanation has one paragraph
for the proposed use and one for its responsibility or constraint. The
linked design owns the full list of required features.

The link of each use case leads to its row of the use-case ledger in
`docs/proposals/edge-control.md`: the `<a id="row-<id>">` in the first cell
of the row, where the features and the status are, not the heading below
the table. Its text holds the name of that row as the ledger gives it,
which the reader finds there: "<row name> in the use-case ledger" in
English, and on `/ja/` 「<Japanese name>」の行を英語で読む：<row name>, with
the name that `docs/ja/guides/edge-control.md` gives to the row. The
guides link the rows with the same texts, the English guide with the row
names, so that links to one place read the same and the ten links read
differently (WCAG 2.4.4, 2.4.9; GOV.UK, Add links). On `/ja/`, a link
from the home page to an English Markdown file on GitHub says that the
destination is in English and has `hreflang="en"`, which is advisory only
(HTML Standard); the section introduction says once that the ledger is
in English. This applies to those links of the home page and to the
links of the guides to the rows of the ledger; the links to release and
pull request pages, and the other links of the Japanese guides to English
files, are not changed by it. The U.S. Web Design System's collection asks
for no generic "read more" link; its advice to keep a collection at six
items or fewer and to mark it up as a list is not taken here, since the
ten items are the rows of the ledger and their markup stays as it is. The
status label stays, and so does the status word at the end of the first
Japanese sentence of an item (設計です, 構想です): in Japanese it marks what
does not exist yet, as "could" and "would" do in English, and the check of
`PlannedUseCases.astro` compares it with the ledger. The repetition
answers the review of #934 on purpose.

The section introduction uses consecutive paragraphs in one column for its
scope and the meaning of its statuses. Both `designing` and `direction` remain
untested as complete use cases; the proposal ledger remains the source of those states. The earlier
model-routing example is explicitly executable. Japanese explanatory copy
uses the glossary's terms, including モデル, while code identifiers remain
unchanged.

The documentation links form a single list with text underlines, without
individual row borders or another section rule. The shared footer boundary
and its metadata separator retain the footer structure of 4.10. Spacing groups the
use cases and links; there are no ornamental cards or blank placeholder
columns. The established hero, routing illustration and typography tokens
remain in use.

### One local routing example across the homepage and trial, 2026-10-30

The homepage uses the mapping of `examples/start/route.rb`, not an integration
fixture with different upstream names. It starts with model A selected and
connects the request model, selected Ruby entry, upstream credential and mock
JSON response. Selecting a model in the browser is a simulation with no network
request. The nearby trial runs the same mapping and lets the reader change the
destination and key, repeat the request, restore the source and shut it down.
The complete mapping retains its canonical copy, while the selected entry is
shown next to the result so mobile readers do not traverse a full code wall.
The advanced integration recipe remains available separately with its original
case/date/commit evidence; mock routing does not demonstrate real providers,
LLM inference, API normalization or MCP interoperability.

The reference relationship is code beside an observable result (Astro and
Tailwind), with a substantial evidence area after the product definition
(Linear, Resend, Next.js and Vite), rather than a fictitious management UI.
Keep fewer nested boxes and shared heading and radius tokens. Source, machine checks and independent first
reading are separate gates. A source rewrite is not visual acceptance.

### Follow the request before expanding the reference, 2026-10-31

Keep the accepted homepage identity while making the LLM-proxy use case
legible to a first-time reader. Explain the application developer's task,
common proxy endpoint and client key, Ruby's model-to-upstream mapping,
nginx's credential replacement and relay, then the response received by the
application. The same local mock example connects the diagram to startup and
curl. Real-provider endpoint, authentication and TLS configuration still need
separate verification; the mock must not imply inference or API conversion.

The request journey uses three ordered, naturally sized rows on desktop and
mobile. Each row pairs its operation with the actual request, mapping or
response. The short canonical mapping is visible, not collapsed beside a tall
response whose grid height leaves empty space. Full integration-test details
remain a separate disclosure. This replaces the earlier two-column selected-
entry/disclosed-mapping arrangement, not its canonical-copy requirement.

Model selection triggers one finite sequence through request, rule and
response, with 180 ms emphasis at delays 0, 180 and 360 ms. No text fades or
moves out of reach, no request is sent, and reduced motion removes the effect
without removing the selected state or ordered meaning. Restrict this timing
exception to these three homepage steps; unrelated transitions retain their
existing limit. Review the real desktop/mobile layout and first-reader
comprehension before treating the iteration as accepted.

### Homepage direction adopted on 2026-12-08

The site follows middleware OSS documentation patterns. The home page
leads with the [v3 direction](v3-plan.md#1-purpose), an nginx-based
gateway for AI applications that combine models, agents and MCP
components. It states that model API relay is the first implementation,
names what the pre-release can do now, and links to the design status of
broader gateway work. The page explains Ruby as the policy mechanism
and nginx as the transport. The [public beta.1 report](https://research.sakura.ad.jp/blog/ngx-mruby-v3-beta1-report)
gives context for the reference proxy and its evidence.

1. Use the short heading “An nginx gateway for AI applications.” /
   「AIアプリケーションのためのnginxゲートウェイ。」 and give
   installation and documentation clear entry points. Name the
   pre-release and stable v2, with v-prefixed release tags.
2. Show source installation commands and the Docker source build
   alongside links to the build requirements and dynamic module guide.
   Show the implemented capabilities, then short static nginx and Ruby
   excerpts with links to their source files and verification.
3. Give the shared dictionary its place in the usage-budget example.
   Explain v2 and v3 status, then link from a brief roadmap to the
   planned uses. Lead the documentation links with common tasks.
4. Keep the reading order visible without a model switch, a traced
   request, value marks, a legend or a section about trying the project
   without a provider API key. Keep measured comparisons in the release
   evidence and technical guides. Preserve ordinary navigation and code
   copy controls.
5. Share the content edges across sections and use the footer and
   new palette and faces recorded for review in the site design. Keep
   prose and wide code in a clear reading order on desktop and phone.

The earlier homepage iterations preserve their original evidence. Review
the new rendered pages under the acceptance procedure below.

### Site design acceptance

Read this section when starting or resuming site work, before changing content
or layout, and before presenting or publishing the result. It applies to the
homepage, trial path, documentation navigation, examples and version entry
pages. These are the sessions' working procedures; they do not change the
repository's authorization, security, review or merge rules.

**Choose the references for the job.** The middleware survey in #954
records the homepage and documentation patterns it observed. "Sources" of
the site design records the references for the current design. When a
change needs more, inspect real desktop and mobile pages, recording the URL, date,
reading order and what the code, illustration or motion helps the reader
understand. Use the relevant observations, not a collage of their components.
Technical sources such as nginx, njs and OpenResty establish capabilities;
their documentation indexes are not the visual template for this landing page.
Do not infer a current design from memory or call an unviewed page inspected.
Reference observations belong in the scoped PR, so they can evolve without
duplicating this procedure.

**Establish the reader's task before styling.** Read the actual implementation,
tests and release state. Write a short content outline identifying the user,
their problem, the concrete input, the Ruby decision, observable output, useful
consequence and how to try it. Attach source/test evidence and distinguish
implemented, planned and unverified configurations. A heading must describe
the supported purpose or operation; reject slogans and claims whose meaning
only becomes clear in a later explanation. A test fixture is evidence, not
automatically a complete user recipe or a verified external integration.

**Make the current implementation intelligible.** The home page should
connect the AI gateway direction to a concrete model API task, the
installed module, a short quick start and the corresponding guides.
The later reading review of 2026-12-08 keeps detailed builds and code
examples in their guides, reached through task-named home links. A reader
should understand the inputs, decisions and observable behavior by reading
down the page. Give v2 a clear entry and mark the v3 pre-release as such.
Show planned MCP behavior with its development status, and check the
bounds of any claim about API formats, provider compatibility, spending
limits or performance against the canonical guide and evidence.

Follow `site/DESIGN.md` for the colors, type, shapes, motion and components,
and judge the background, typography, controls and diagrams together. Personal reference photographs are not public
assets. Motion must help explain a real state or flow and retain its meaning
when reduced motion is enabled. Do not add decorative left-edge lines.
Read [Layout and type hierarchy](#layout-and-type-hierarchy) for shared roles.

**Read a continuous section, including temporary states.** The reading-order
correction of 2026-12-08 in `site/DESIGN.md` supersedes the earlier paired
heading/description and code columns. Follow heading, explanation,
configuration, handler and sources without horizontal jumps. Review the gap
between two complete examples: it must separate examples more clearly than
it separates an explanation from its code. Click copy and inspect the success
message while it is visible, then after it disappears, with normal and enlarged
text. Stable idle boxes and correct clipboard bytes alone do not pass this check.

**Inspect the complete journey.** Follow the home page into installation
and the documentation. Check the v2 entry when affected. Current entry
pages must describe current use; do not lead with an old wiki introduction or
historical benchmark. Preserve useful historical references and contracts when
moving old material. Group navigation by reader task, with a clear destination
per entry, instead of packing many links into a paragraph. A capability/status
ledger should normally use sections with nearby evidence; reserve tables for
comparisons that benefit from aligned columns. Do not force horizontal scrolling
to read examples, status explanations, paths or navigation. Verify each code
area, inline-code cell and affected table, not only the page's overall width;
wrap or restructure without clipping or tiny text. Code copies retain the full
canonical source, independent of visual wrapping.

**Require an independent first reading.** Give the reviewer actual rendered
pages or full-context screenshots, the routes and supported viewports, but not
the author's intended answers or an approving summary. Before reading the
implementation rationale, the reviewer writes what the page visibly tells them:
what the software does, who would use it and why, what changes in the example,
what is available now, and the next action. They identify where each answer
comes from and any point where the reading order or diagram leaves them
guessing. An answer supplied by the author or inferred only from source code
does not count. Missing or wrong answers block design acceptance; restructure
the relevant content rather than adding another label to explain the layout.

The reviewer then checks the source claims, shared type roles and every
secondary label/arrow for necessary meaning. Inspect desktop and mobile
overviews with adjacent sections in the two patterns below, plus zoom,
keyboard focus, code copies and reduced motion. For code width, use the
existing 320/390/768/1440 px checks in both languages and require each code
region's `scrollWidth <= clientWidth + 1`. A screenshot cannot establish copy
correctness or motion behavior. Automated checks and first-reader findings are
separate evidence, and neither replaces the other.

**Measure two patterns.** The layout and wrapping checks measure only PC
at 1440 by 900 px in Chromium and iPhone Safari at 402 by 664 px in WebKit.
No other widths, browsers or font combinations are added. The replacement
of Starlight (5.4) sets the mobile pattern to 402px. The content area has
a fixed width, so a correct
rendering at full screen is what the PC pattern establishes. The runtime
prefers system Japanese fonts, with bundled Noto Sans JP as a fallback.
Measure both Hiragino Sans (`--ja-face hiragino`) and Noto Sans JP
(`--ja-face noto`). Shared rem roles use the browser default root size,
including on phones, and respect text enlargement.
`site/scripts/lib/patterns.mjs` holds the two patterns. The scripts measure
each engine in its own pattern. Use the iPhone pattern to measure the
narrow-screen guidance of 4.9.

**Get the owner's approval on rendered screens.** Keep the site rebuild as
a draft during checks and review. Show the ordered English and Japanese
pages on desktop at 1440 and 2000 px and on a 402 px phone, in light and
dark modes. Include the affected guide and stable entry when the shared
layout changes. The owner approves the rendered design before merge.
The additional desktop screenshot belongs to visual review. The automated
layout patterns are the two defined above.

**Leave a reproducible checkpoint.** In the PR, record the rule sections read,
content outline and evidence, reference observations, tested head, actual URLs
and viewport sizes, contextual images, the reviewer's answers, issues resolved
and checks not run. No CI job runs the browser checks: the run of `npm run
check:ci` on the tested head, with its last lines, is the evidence of the
automated checks, and the reviewer checks that it is quoted for that head. A follow-up review can focus on changed or unresolved
areas; do not repeat unchanged successful tests just to increase a count.
Before handoff, confirm AGENTS/CLAUDE/DEVELOPMENT links still reach these rules
and update HANDOFF's state. Do not mark the whole design complete while known
reader-comprehension problems remain.

### Layout and type hierarchy

The shared design procedure applies to human, Claude and Codex contributions.
Relationships and reading order come first from alignment, proximity, whitespace
and the existing heading hierarchy. Do not add a repeated caption, number or
arrow to compensate for a layout that does not communicate them. A link does
not need a trailing arrow. Retain arrows only where their direction adds
necessary meaning; disclosure chevrons, state indicators and technical mappings
are functional content. On narrow screens, stack related content closely
instead of reserving a separate row for a downward arrow.

Typography uses roles from `site/src/styles/tokens.css`, applied by shared styles:

| Role | Token / shared selector |
|---|---|
| Homepage title | `--text-home` / `h1#_top` |
| Section heading | `--text-h2` / `h2` |
| Item or peer diagram heading | `--text-h3` / `h3` |
| Body and primary control | `--text-body` |
| Supporting note, provenance or availability | `--text-caption` |
| Code | `--text-code` (the existing `--text-nav` size) |
| Navigation | `--text-nav` |

The same role has the same size within each language and breakpoint. Keep
responsive title values in the token file, not in component styles. Establish
importance through placement, spacing and restrained font weight before adding
a size. A new role or size needs an explicit reason, a shared token and visual
review; no one-off component size. Removing redundant labels must not remove
version status, unimplemented limitations, code provenance or useful instructions.

Apply the independent first-reading and actual-page review in
[Site design acceptance](#site-design-acceptance). During the subsequent type
review, compare peer heading/control roles and their computed sizes. For every
arrow or secondary label, identify the information lost without it; remove it
or fix the layout when the answer is none.

### Sharing and README identity, 2026-10-29

Two product-level sharing cards: `ngx-mruby-share-stable-2.png` for the v2
pages under `/v2/` ("Ruby inside nginx. HTTP and stream.") and
`ngx-mruby-share-v3-4.png` for the v3 pages and the README ("ngx_mruby
3.x", in development, "Model API routing in nginx."). They make no
performance claim; page titles, descriptions and canonical URLs stay
page-specific. `site/scripts/render-brand.mjs` draws them from the flat C
mark in the ruby accent, the light palette of `tokens.css`, Schibsted
Grotesk and the Geist Mono wordmark, with no gradient (`site/DESIGN.md`,
"Components"). Run `node scripts/render-brand.mjs` and `node
scripts/render-brand.mjs --v3` from `site/` after `npm ci` and the
Playwright Chromium install; the renderer uses only embedded local assets,
and the PNGs are committed for offline builds. A new drawing gets a new file
name, so that services that cached the old card fetch the new one; the old
files stay for links that name them. `site/scripts/lib/brand.mjs` gives the
paths, dimensions (1200 by 630, a choice of the card, not an Open Graph
requirement) and alternative texts, and the deployment check verifies the
dimensions and the OG and X metadata of every page. The header and the
favicon use the small monochrome marks; the favicon has an opaque dark tile.
Historical `misc/logo.png` and `site/public/favicon.png` remain so that
existing external links do not break.

The [Open Graph protocol](https://ogp.me/) was checked on 2026-10-29 for
the image URL, type, dimensions and alt properties. How a service renders
the card, and when it refreshes its cache, is not verified.


### Complete API names in search, 2026-10-30

Pagefind 1.5.2 segments Japanese body text and browser queries differently
for names such as `mruby_content_handler`. A successful search for an
unrelated prefix is not evidence that the reference is reachable. The
canonical-page generator therefore derives a deduplicated identifier list
from the title and complete Markdown body and emits one searchable
`identifiers` metadata field in the page head. No manually maintained
keyword list, visible duplicate text or query rewrite is used. The search UI
hides only this indexing field, preserving other result metadata. Code and
machine-readable Markdown remain unchanged.

This uses Pagefind's documented [searchable metadata](https://pagefind.app/docs/metadata/).
`check-search-identifiers.mjs` checks that English/Japanese searches on both
versions reach the appropriate directive and Ruby reference pages, and that
an unknown exact-phrase query returns no result. The existing search UI and
version-isolation checks remain in place. Generator fixtures check complete
names in metadata and unchanged canonical code/Markdown. `npm run check:ci`
runs both checks, and `site.yml` the generator fixtures (`npm test`) on the
push to `next`.

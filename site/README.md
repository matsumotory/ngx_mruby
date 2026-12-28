# The ngx.mruby.org site

This file describes how https://ngx.mruby.org is built from this
repository: the kinds of page and their routes, the versions and the
languages, the diagrams and the samples, the generator, the deployment and
the rules for the checks. [`DESIGN.md`](DESIGN.md) beside it is the single
source of the design rules (colors, type, layout, components) and holds the
procedure for site work, [Site design acceptance](DESIGN.md#site-design-acceptance).
"The site" in [AGENTS.md](../AGENTS.md#the-site) gives the commands, the
generator's details and what each check script checks.

The site was planned and decided in the site proposal, archived as
[`docs/proposals/archive/site.md`](../docs/proposals/archive/site.md)
once its steps were done. The archive keeps the history: the state of the
old site, the tools compared, the steps and their pull requests, the dated
iterations of the home page, and the sources read. Where a rule below
comes from a decision of that proposal, the reason is given with the rule.

## Purpose and readers

The site has three jobs:

1. Show on the first screen what ngx_mruby is and does, in a picture, and
   give the reader the next step: a prompt for their agent, or a command.
2. Take a reader from nothing to nginx running a Ruby handler, on current
   nginx and mruby, in minutes, by hand or through an agent.
3. Hold the guides, reference and explanations for v2 and v3, in English
   and Japanese, rendered from the Markdown in this repository so that the
   site and GitHub show the same text, with the same content as Markdown
   and `llms.txt` for agents.

| Reader | Arrives with | Needs first |
|---|---|---|
| nginx operators | a production nginx and a decision to add: access control, routing, a rate limit, a certificate lookup | an install path for their nginx version, the directive reference, what runs per request and its cost |
| Ruby developers | Ruby, often without nginx internals | what mruby is next to CRuby, how long Ruby state lives across requests, the Ruby API, examples that run |
| people building LLM agent infrastructure | a gateway to put in front of Claude Code, Codex or a provider API | what Ruby decides and what nginx relays, the protocol scope, the measured cost per request, a reference proxy that runs |

English is primary and Japanese is a translation (decision 9 in
[section 7 of the v3 plan](../docs/proposals/v3-plan.md#7-decisions-and-rationale)).

## Kinds of page and routes

- **One source per fact.** Markdown under `docs/` (English) and `docs/ja/`
  (Japanese) is the source; the site renders it and GitHub shows the same
  files. `README.md` keeps the definition, the branch table and links into
  the site.
- **Four kinds of page**, as
  [Pillar F](../docs/proposals/v3-plan.md#pillar-f-documentation-site-examples-video)
  of the v3 plan proposes after Diátaxis: Start (tutorial), Guides
  (how-to), Reference and Concepts (explanation).
- **Version and language** appear in the URL and the header of every page.
- Pages with three or more second-level headings get an on-page table of
  contents (U.S. Web Design System, in-page navigation).

Japanese pages have the same paths under `/ja/`. `docs/proposals/` stays
on GitHub only. The site has no page that compares ngx_mruby with njs or
OpenResty, and no place for an introduction video until one exists
(decided on 2026-10-15).

| Path | One line | Built from |
|---|---|---|
| `/` | what it is, who it is for, the ways in | `src/home-page/`, with every word, the title and the description in `text.mjs` |
| `/start/` | run nginx with a Ruby handler in Docker, then change it | `examples/start/README.md` |
| `/guides/install/` | images and packages, dynamic module, build from source | [docs/install](../docs/install/README.md) |
| `/guides/<task>/` | one task per page: access control, routing, rate limit, observability with `ngx_otel_module`, certificate lookup, TCP and UDP; a sample per page and per use case ([Samples](#samples)) | [docs/use_case](../docs/use_case/README.md), `docs/guides/`, `test/conf/` |
| `/guides/gateway/` | the rules of the home page in Docker: the route of a model, the token limit of a key, the MCP tools of a client | `examples/gateway/README.md` |
| `/guides/agent-proxy/` | what Ruby decides and what nginx relays for LLM agent traffic, with the three v3 diagrams and today's recipes as samples | `docs/guides/agent-proxy.md` |
| `/reference/directives/` | syntax, context, phase and version per directive | [docs/directives](../docs/directives/README.md) |
| `/reference/ruby/` | classes and methods | [docs/class_and_method](../docs/class_and_method/README.md) |
| `/reference/build/` | configure options, default gems, tested nginx, mruby and OpenSSL, the build layout diagram | `docs/reference/build.md` |
| `/concepts/` | the mruby VM per configuration and what lives across requests, phases and filters, async, the trust boundary, with their diagrams | `docs/concepts/` |
| `/releases/` | changes per release, behavior changes first; branches; support periods | `docs/releases/`, [Branch strategy](../README.md#branch-strategy) |
| `/security/` | private reporting, supported versions, trust boundary, advisories | [SECURITY.md](../SECURITY.md), `docs/security/` |
| `/contributing/` | proposing a change, PR template, tests, agents and people, where to ask | `CONTRIBUTING.md`, [AGENTS.md](../AGENTS.md), [PR template](../.github/PULL_REQUEST_TEMPLATE.md), docs/test |
| `/v2/…` | the v2 pages, changed only by fixes | `docs/` on `master` (on `v2.x` after the promotion, [Repository layout and the generator](#repository-layout-and-the-generator)) |

## Versions and languages

- v3 at unprefixed paths, v2 under `/v2/`: Pillar F's "stable URL" with
  "no live version switcher". These URLs hold before v3.0.0 too, with the
  development banner below from the launch (decided on 2026-10-15). The
  footer links each page's version to the other version's index
  ([Components and interactions](DESIGN.md#components-and-interactions)
  in `DESIGN.md`).
- Until v3.0.0, every v3 page carries a banner: v3 is in development, the
  current release is v2, its documentation is under `/v2/`; and every v2
  page carries one that names v2 the current release and links to the
  v3 documentation. Then the v2 banner gives the end of v2 support instead,
  and the v3 pages carry none.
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
- Japanese pages live under `/ja/`, from `docs/ja/<path>.md`. Every page
  written by hand is translated into Japanese; the reference generated
  from `src/` stays in English under `/ja/` with a notice (decided on
  2026-10-15). The handoff page follows the same policy:
  `/ja/contributing/handoff/` shows the English text of `docs/HANDOFF.md`
  with a Japanese notice, as the generated reference does. An untranslated
  page shows the English text with the site’s fallback notice.
- `<html lang>` on every page, `lang="en"` on English passages in Japanese
  pages (WCAG 3.1.1, 3.1.2), and `hreflang` links to the page itself and
  the other language with absolute URLs, English as `x-default` (Google
  Search Central). Search keeps one index per version and language.
- Japanese copy has no space typed between Japanese and Latin characters;
  `text-autospace` in the site stylesheet adds the gap. No em dashes or emoji; parentheses only for identifiers and
  first uses of abbreviations (owner's practice).

### Search and sharing

The page title, language alternates and canonical URL follow the route.
`src/own/descriptions.mjs` supplies the short description for search and
Open Graph. Keep the task in each language in sync with the guide. New
routes without a summary use the page title with its documentation line.
English documents under Japanese navigation identify the language of the
body. Release notes use their target version and mark missing tags as
unreleased. Home descriptions come from the two index files.

The root page declares the site name with WebSite structured data.
`public/robots.txt` lists both sitemap indexes. The v2 build omits the
duplicate policy, and the error page stays out of search.
`scripts/check-deploy.mjs` checks these declarations on the combined build.

## Diagrams and samples

The site carries many diagrams and samples (decided on 2026-10-15),
especially for the content towards v3. This section describes which
diagrams there are, how they are drawn, the samples, and how both are kept
true.

### Diagrams

Each diagram names the source it describes, at `next` 73fc9098f
(2026-10-15) unless a later commit is given.

| Diagram | What it shows | Source it describes | Page |
|---|---|---|---|
| Request phases | nginx's HTTP phases in order; in which of them ngx_mruby runs a handler from a file and an inline one (post-read, server rewrite, rewrite, access, content, log); `mruby_set` inside the rewrite module's script; where the header and body filters and the SSL handshake handler come; the directive for each; and, for TCP and UDP, the one stream handler | `src/http/ngx_http_mruby_module.c` lines 635 to 718 (`ngx_http_mruby_handler_init`), 1453 to 1525 (`mruby_set` through `ndk_set_var`), 428 (the certificate callback); `src/stream/ngx_stream_mruby_module.c` line 760 (`NGX_STREAM_ACCESS_PHASE`); the `ngx_http_phases` list of nginx 1.31.6 | Concepts: phases |
| Filter chain | ngx_mruby's header filter and body filter in nginx's two filter chains, after nginx's not-modified header filter and its range and copy body filters and before the filters of nginx's other modules; what each receives; that the body filter reads a response of known length as one buffer and passes a response without `Content-Length` on unread | `src/http/ngx_http_mruby_module.c` lines 1666 to 1676, 1824 to 1844 | Concepts: phases; Reference: directives |
| Non-blocking wait | `Nginx::Async.sleep` in a handler: the handler's fiber yields, a timer goes into nginx's event loop, the worker serves other connections, and the timer's handler resumes the fiber | `src/http/ngx_http_mruby_async.c` lines 356 to 403 (`ngx_mrb_async_sleep`), 309 to 341 (`ngx_mrb_timer_handler`), 240 to 307 (`ngx_mrb_post_fiber`), 186 to 238 (`ngx_mrb_run_fiber`) | Concepts: async |
| One `mrb_state` per worker | the `mrb_state` that nginx opens for an `http {}` block while it reads the configuration; the copy that each worker has after the fork; `mruby_init_worker` and `mruby_exit_worker`; what persists in a worker between requests (globals, constants, methods, classes); that only `mrb->exc` is cleared; that workers share nothing in Ruby, except the shared dictionary of v3 (`mruby_shared_dict`, #898) | `src/http/ngx_http_mruby_module.c` lines 999 to 1023 (`mrb_open`), 724 to 727 (`ngx_mrb_state_clean`), 601 to 633 (worker start and exit) | Concepts: lifetimes |
| Build layout | `build_config.rb` and mruby's `rake` producing `libmruby.a`; `./configure` writing `config` and `Makefile` from `config.in` and `Makefile.in`; nginx's `--add-module` or `--add-dynamic-module` producing a static binary or one module file that holds `ngx_http_mruby_module`, `ngx_stream_mruby_module` and ngx_mruby's upstream keepalive module; where `ngx_devel_kit` comes in | `config.in` lines 1 to 81 (the dynamic and the static branch, and `have=NDK_SET_VAR` for `ngx_devel_kit`), `Makefile.in` lines 27 to 28, 103 (nginx's configure with `--add-module=$(NDK_ROOT)`) and 118, `configure.in` lines 190 to 194 (`NDK_ROOT`), `build.sh`, `build_config.rb` | Reference: build |
| Agent proxy: the request (v3) | a client request through the server rewrite handler (the client key; 401 with a JSON body before any upstream), the access handler (the `model` of the body, the allowlist and the budget; 403 and 429; the upstream and the provider credential), and `proxy_pass` with the `Host` and SNI of the chosen provider; on an upstream 529, `error_page 529 = @name` to the location of another provider | [v3-plan, "Agent proxy: the v3 use case"](../docs/proposals/v3-plan.md#agent-proxy-the-v3-use-case); for what exists today, `test/conf/conf.d/60-agent-proxy.conf` and `test/t/cases/agent_proxy.rb` | Guides: agent proxy |
| Agent proxy: the streamed response (v3) | the provider's server-sent events relayed to the client byte for byte as they arrive; the event filter framing events in C and calling Ruby once per listed event; the usage read from `message_start` and `message_delta`, or from the terminal `response.*` event; the counters of the shared dictionary charged when the response ends or is cut; the log handlers before `access_log`; the first-byte deadline and `proxy_read_timeout` as the idle timeout | the same section of the plan, its feature rows 7a to 7c, of which 7a and 7c exist on `next` | Guides: agent proxy |
| Agent proxy: the endpoints (v3) | what the proxy answers itself (`GET /v1/models` from the client's allowlist; its own 401, 403, 429 and 504), what it passes through unchanged (`POST /v1/messages`, `POST /v1/responses`, their streams, upstream errors with their bodies), and that it refuses `Upgrade` | the same section of the plan, "Protocol scope" | Guides: agent proxy |

The three agent proxy diagrams show v3 features of which some are not merged
yet. Until v3.0.0 they carry the label "New in v3, in development" and sit
under the banner of [Versions and languages](#versions-and-languages). Each
element says whether it exists today
(the recipes of `test/t/cases/agent_proxy.rb`, or the case that the element
names) or which step of the plan adds it (7b to 7e), with the symbols of the
owner's practice: a filled circle for what exists, a dashed ring for a
later step, and a legend beside the diagram. The pictures of the home page
need no legend and have other rules ([The pictures of the home
page](DESIGN.md#the-pictures-of-the-home-page)). No element is at the next step, so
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

The generator ([Repository layout and the generator](#repository-layout-and-the-generator))
turns the block into an HTML `figure`. The figure
holds a grid with `role="img"` and an `aria-label` taken from the caption,
which holds the drawing, inlined and hidden from screen readers, and each
label as HTML text, placed over or beside the drawing by the grid; the
`figcaption` stays outside the element with `role="img"`, whose children
are presentational, so that screen readers read the source lines too. The
three ways compared:

| | Labels in HTML, drawing in SVG | SVG with its own text | Mermaid |
|---|---|---|---|
| Reading without JavaScript | yes: the generator writes HTML and inline SVG | yes | no, unless a browser runs in the build: `astro-mermaid` 2.1.0 does "client-side rendering", and `rehype-mermaid` 3.0.0 "uses Playwright" outside browsers |
| Colors from the tokens in both themes | yes: the classes refer to the tokens | yes, with the colors repeated inside each file for GitHub | no: Mermaid's theming engine "will only recognize hex colors", and `rehype-mermaid`'s inline SVG output does not support its `dark` option |
| A vertical arrangement below 640 px | yes: the labels move with CSS over a second drawing | a second file per arrangement | no: one layout for every width |
| Size of the labels | the page's text, 14 px or more at every width, enlarged by 200% text (WCAG 1.4.4) | scales with the drawing, so it depends on the width | scales with the drawing |
| Japanese labels | from the Japanese page itself | a second file per language | a second source per language |
| On GitHub | the block reads as a list of its labels; the drawing is not shown | shown as an image | rendered |

The site uses the first way. It is the owner's practice: the corporate
site's design document sets figure text in HTML and draws only lines and
symbols in SVG, the corporate site's diagram components and the landing
page's figure components contain no SVG `<text>` element, and the profile
site's charts are HTML and CSS. Its cost is a small layout per
diagram and arrangement, and that GitHub shows the label list instead of
the picture; the facts of each diagram are also in the text (below), so
`docs/` reads completely on GitHub. Mermaid becomes the tool if the
hand-drawn diagrams fall behind the code (the check below lists them).

**Japanese labels.** The diagram block of `docs/ja/<path>.md` gives the
Japanese text for the same keys, so the Japanese page takes its labels from
its own translation. The generator stops the build when the Japanese
block lacks a key of the English block or has one that the English block
does not have. Until a page is translated, the site's fallback route shows the
English page, labels included. Japanese labels wrap by phrase with `<wbr>`
and `keep-all`, as the corporate site's figure text does. The checks of the
Japanese pages (`check-japanese.mjs`, `check-japanese-lines.mjs`) check
that every diagram on `/ja/` takes its labels from `docs/ja/` and that no
label overflows its place in the two patterns of
[Site design acceptance](DESIGN.md#site-design-acceptance) (402 and 1440 px).

**Drawing rules**, after the owner's practice:

- Boxes and lines in `border-strong`, strokes of 1.5 to 2 px with round
  caps and `vector-effect: non-scaling-stroke`, so that lines keep their
  width when the drawing scales; labels in `text` or `text-muted`, never in
  a diagram color; the accent on at most two marks; no shadow, gradient or
  hover. Directive, function and file names are in the monospace face.
- A line joins two elements only where the diagram states a relation
  between them, such as an order or a flow. A diagram of kinds, such as
  the agent proxy endpoints, draws no line between its items, in either
  arrangement (chosen after the review of #622).
- Labels are short HTML text at 14 or 15 px (the caption and navigation
  sizes of [Color and typography](DESIGN.md#color-and-typography) in
  `DESIGN.md`), where the owner's figures go down to 13 px; details go into
  the text around the diagram.
- A diagram fits one screen at 402 by 664 and at 1440 by 900 px, so that the
  reader sees it whole, and takes a vertical arrangement below 640 px
  instead of scrolling sideways.
- Each diagram has a caption that says what it shows, and the facts it
  shows are also in the text or a table (WCAG 1.1.1). The figure's
  `aria-label` says what the diagram shows, and the drawing is hidden from
  screen readers, as on the corporate site.

**Keeping them true.** Under a diagram's caption, a note gives the source
it describes and when: a lead line with the commit and its date, then one
item per file with its lines, for example "`src/http/ngx_http_mruby_module.c`
lines 635 to 718", at the caption size of 14 px, so that the Japanese
caption stays readable at narrow widths (the review of 2026-10-29). A
check (`check-diagrams.mjs`) reads these lines: it
fails when a named file or line range no longer exists, and lists in the
run summary every diagram whose lines changed since its commit
(`git log -L <start>,<end>:<file> <commit>..HEAD`). The session that
redraws or confirms such a diagram moves the commit and the date.

### Samples

**How a sample is made.** A sample is a `server {}` fragment in
`test/conf/conf.d/`, its script in `test/html/`, and a case in
`test/t/cases/` that compares the whole response body and the headers that
the page shows, written as
[docs/test](../docs/test/README.md#add-a-test-as-a-fragment-and-a-case-file)
describes. The generator copies the configuration, the script, the request
and the response that the case compares into the page, with a line that names the case and the
date of the last commit to those files. Nothing is copied by hand, and the
generator stops the build when a referenced file or case is missing.
`examples/<use>/` of Pillar F packages the same configuration and script
with a `compose.yaml` for readers who want to run them, and its CI job
compares the output with the same expected response: each
`examples/<use>/` starts in CI and returns the output its README states.

A sample whose case needs a module that is not part of ngx_mruby, and that
CI therefore runs only in the runs that build every cell of the matrix,
says so with the line `ci: full-matrix` in its block: the line under the
sample then names those runs. The observability guide is the one such
sample ("OpenTelemetry" in [docs/test](../docs/test/README.md#opentelemetry)).
The line under any other sample does not say when its case runs: the test
suite runs the case in every run of the suite, and CI runs the suite for a
change of the code or the tests and every night, not for a change of the
docs or the site alone ("Which jobs a run starts" in
[docs/test](../docs/test/README.md#which-jobs-a-run-starts)).

**One sample per use case of [docs/use_case](../docs/use_case/README.md):**

| Use case | Today | As a sample |
|---|---|---|
| Hello world | `mruby_content_handler` with `Nginx.echo` | a fragment and a case that compares the body |
| Reverse proxy | `mruby_set` picks a backend for `proxy_pass` at random | a fragment with two backends; the case checks that both answer |
| Change to maintenance mode with Redis | needs `mruby-redis`, which `build_config.rb` comments out | a sample when `mruby-redis` is back in the default build (the queue of [HANDOFF](../docs/HANDOFF.md#queue)) and the test job runs a Redis server; until then, the page marks the example as untested |
| Markdown web page | needs `mruby-discount`, which `build_config.rb` comments out and which does not build at present | a sample when a CI job builds that gem; until then, the page marks the example as untested |
| Output filter converting Markdown to HTML | relies on `mruby_output_filter`, a configuration error since its removal | rewritten with `mruby_output_body_filter`; its filter part becomes a sample on the default build, the Markdown part waits as the use case above |
| File based access list | `mruby_access_handler` reads a deny list | a fragment with a list file in `test/html/` and two locations; the cases expect 403 for a listed client and 200 for another |
| File server like Dropbox link | needs `mruby-redis` | as the maintenance mode use case |

**Guides.** Each `/guides/<task>/` page carries at least one sample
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
The expected values are in files next to the scripts, which the case reads
and the generator copies, so that nothing on the page is copied by hand.
The samples of the planned features of step 7 of
[the v3 plan](../docs/proposals/v3-plan.md#6-order-of-work-decided-2026-10-03-the-priority-paragraph-and-steps-2-4-7-and-8-amended-2026-10-04)
(`body_json` and the event filter of 7b, timers and Redis of 7d, the
reference proxy of 7e) appear when the feature and its test merge; a page never shows a sample
of a feature that has not merged. The shared dictionary of 7a (#898) and the
first-byte deadline of 7c (#899) have their samples in the directive reference. Until v3.0.0, each v3 sample carries the
label "New in v3, in development".

### The home page example

The site has no live endpoint (decided on 2026-10-15): what a page
shows of a response is what CI compares, with the date of the last change
to those files. Performance appears only as measurements of the perf lane
with their date and method, never on the home page; the 2014 benchmark and
its TechEmpower link are gone (decided on 2026-10-15). The home page holds
no sample. It shows in pictures what one Ruby file of the test suite does,
`test/html/home_gateway.rb` ([The pictures of the home
page](DESIGN.md#the-pictures-of-the-home-page)), and hands over texts with which a
reader talks a use over with an agent ([The asks of the home
page](DESIGN.md#the-asks-of-the-home-page)). One of them runs the same rules in
Docker, from [`examples/gateway/`](../examples/gateway/README.md). The
nginx and Ruby examples are excerpts with links to their sources and tests
in `docs/guides/proxy-examples.md`. A new guide is linked from the
documentation index, `docs/README.md` and `docs/ja/README.md`, not from the
home page.

The example of the first home page of the rebuilt site remains a test of
a content handler, written the way
[docs/test](../docs/test/README.md#add-a-test-as-a-fragment-and-a-case-file)
describes: a `server {}` in `test/conf/conf.d/` on a port of its own,
its Ruby script in `test/html/`, and a case in `test/t/cases/` that
compares the whole response body, and the headers the page showed, with a
file of expected output next to the script
(`test/t/cases/home_example.rb`, `test/conf/conf.d/70-home-example.conf`).
The generator copied the configuration, the script and that file into the
home page, so the page showed what `test.sh` checks, with the date of the
last commit to those files. No page shows this example now: #668
(2026-10-30) put a sample of the agent proxy in its place.

## Complete API names in search

Adopted on 2026-10-30. Pagefind 1.5.2 segments Japanese body text and browser queries differently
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

## Repository layout and the generator

- `site/` on `next`: `package.json`, `package-lock.json`,
  `astro.config.mjs`, the home pages in `src/home-page/` (their words, titles
  and descriptions are in `text.mjs` there; `src/content/docs/index.mdx` and
  `ja/index.mdx` only enter them among the pages),
  site-owned layouts and components, `src/styles/tokens.css`, `public/`
  (logo, favicon, the verification file that
  [Deployment and previews](#deployment-and-previews) keeps), `scripts/`
  (generator and checks) and `art/`. The programs in [`art/`](art/README.md)
  make all pictures of the home pages; the build does not run them,
  because the pictures are committed. Those that go on with the scroll position
  (`src/home-page/film/reel/`) are tens of megabytes, more with each version, and
  every clone would have all versions, so they are not here:
  `scripts/pictures.mjs` brings them before the build from the host that serves
  them to the readers, checks each by its SHA-256 (`reel/source.json` has that of
  their list), and says how new ones get there. The source archives
  and tarballs, from which one builds ngx_mruby, do without the larger pictures at
  which it rests (`src/home-page/film/.gitattributes`).
- `docs/` stays the English source, `docs/ja/` the Japanese one, both
  readable on GitHub. The drawings of the [diagrams](#diagrams) are
  `site/src/diagrams/<name>.svg`; their labels are in the pages of `docs/`
  and `docs/ja/`.
- **The generator** (`site/scripts/sync-docs.mjs`) runs before
  `astro build`. For each Markdown file under `docs/` except `proposals/`, it
  writes a page into `site/src/content/docs/`, at the folder of its route,
  beside the committed files of the home pages, which `.gitignore` keeps
  tracked while it ignores the rest of the folder: the
  title from the first heading (a heading with HTML stops the build), `lastUpdated` from
  `git log -1 --format=%cs -- <file>` in the schema’s explicit date field, `README.md` as the folder index, relative
  links rewritten to site routes, links into `src/` or `test/` turned into
  GitHub URLs. It turns each diagram block into a figure with HTML
  labels around the inlined drawing, and copies each [sample](#samples) from the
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
  the current version. The environment rule of
  [Deployment and previews](#deployment-and-previews) moves with them.
  That procedure says how: in its step 4, a pull request to `next`
  makes `site.yml` run on and deploy from `master` and build `/v2/` from
  `v2.x`, and removes `site-v2.yml` and `site-dispatch.yml`; on the day of
  its step 5, the owner moves the deployment branch rule to `master`; in
  its step 7, the pull request to `v2.x` points the mirrored copies of
  those two workflows at `v2.x` and the dispatch at `--ref master`.
- **Check scripts in Python**:
  [check_links.py](scripts/check_links.py) resolves the relative links and
  heading anchors of Markdown files, and [contrast.py](scripts/contrast.py)
  checks the role pairs of the colors of `DESIGN.md` and the code colors
  in `tokens.css`. Both
  run with Python 3 and no packages. The other checks are
  Node.js scripts beside them ("The site" in AGENTS.md).

## Deployment and previews

- `.github/workflows/site.yml` on `next` runs on every push to `next` and
  on `workflow_dispatch`, not on pull requests, because since
  2026-11-02 CI is not relied on for what runs locally ("Decisions"
  of `docs/HANDOFF.md`), and the author of a pull request that touches
  `site/`, `docs/` or `examples/` runs `npm run check:ci` in `site/`,
  which runs the checks of the build job and every browser check ("Site
  CI" in `docs/test/README.md`; for the home pages alone, `npm run
  check:home`, which may follow the merge: "The site" in `AGENTS.md`). Pushes are not filtered by path because
  `docs/` links to files outside `docs/` and `site/` (`AGENTS.md`,
  `build_config.rb`, `.github/workflows/test.yml` and others), and the
  generator stops on a link to a path that git does not track: a merge
  that removes or renames such a file fails on its push, before it
  deploys. The build job checks out `next` with full history
  and `master`, runs `npm ci`, the generator, both builds, Pagefind and the
  checks that need no browser, and uploads the result. The deploy job runs
  `actions/deploy-pages` (v5.0.1) with `pages: write` and
  `id-token: write`, one deployment at a time, and only when `github.ref`
  is `refs/heads/next`; actions are pinned by commit SHA (Pillar G). A
  deployment from `next` is refused before the settings below, so the
  deploy job came after them.
- **A change to `docs/` on `master`.** `.github/workflows/site-dispatch.yml`
  on `master`, on every push (not filtered by path, for the reason above:
  the v2 pages link to files outside `docs/`), calls
  `gh workflow run site.yml --ref next` with the job's token and
  `permissions: actions: write`, and fails when it cannot name the run
  that the dispatch started. A
  `repository_dispatch` would run on the default branch, where setting 2
  refuses the deployment; a `workflow_dispatch` runs on the ref it names.
  GitHub's documentation allows that once the workflow has run, as
  `site.yml` has on `next` since its first version, but also says that the
  workflow must be on the default branch (appendix B of the
  [archived proposal](../docs/proposals/archive/site.md) quotes both). A
  run on 2026-10-30 settled it (#656): with `actions: write` the job's
  token started `site.yml` on `next`, which was not on `master`; with
  `actions: read` GitHub refused the dispatch with HTTP 403. No token or
  `site.yml` on `master` is needed. `site-dispatch.yml` triggers only for
  pushes to `master`, so its copy merged into `next` does not dispatch on a
  push there.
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
- Settings, made by the owner in this order, which follows
  the `actions/deploy-pages` README (Security considerations, items 4 and
  5): with a source branch, the environment's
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
     any rule that setting 1 added. Without a rule, a workflow pushed
     on any branch, including the topic branches that agents
     push, can publish ngx.mruby.org without the review and the merge
     conditions of AGENTS.md. The GitHub Pages documentation recommends "a
     deployment protection rule so that only the default branch can deploy
     to this environment", but the default branch is `master`, so that rule
     as written would refuse the deployment from `next`.

  Setting 1 comes first, because a rule for `next` set while the source is
  still a branch would let a deployment from `next` replace the live site
  early.
- **The Google verification file.** `googleba3435e4002729b6.html`, the
  Google site verification file of the old site (added on 2014-03-08), is
  kept in `site/public/` (decided on 2026-10-15).
- **No analytics.** The site launched without analytics (decided on
  2026-10-15); the old site loaded Google Analytics `ga.js` with a
  Universal Analytics property, whose hits Google stopped processing on
  2023-07-01.
- **Discussions and the wiki.** GitHub Discussions are on and linked from
  Contributing, and the wiki is off after the launch (decided on
  2026-10-15).
- **Previews.** GitHub Pages has no public per-pull-request preview:
  `actions/deploy-pages` calls its `preview` input "only in alpha currently
  and is not available to the public". The author of a pull request that
  touches `site/` or `docs/` builds the site and takes the screenshots
  locally (`npm run check:ci`, then `npm run preview`), and the
  run of `site.yml` on the push to `next` uploads the built site as a
  workflow artifact. A preview on another host needs a token that pull
  requests from forks cannot use, so it is not used.

## Checks

Each check of the site passes or fails on measured values. Each check
script is first shown to fail on a planted fault; once it exists,
`npm run check:ci` runs it, which the author of every pull request that
touches `site/` or `docs/` runs, and `site.yml` runs the checks that need
no browser on every push to `next`. "The site" in
[AGENTS.md](../AGENTS.md#the-site) lists the scripts and what each checks, and
says what a change of the home pages alone needs before the merge, and what
after it.

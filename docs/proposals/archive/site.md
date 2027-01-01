# Proposal: the ngx.mruby.org site and the documentation it is built from

Status: archived on 2026-12-12, with every step of section 6 done. The
specification of the site is now in
[`site/README.md`](../../../site/README.md) (the kinds of page and routes,
versions and languages, diagrams and samples, search, the repository
layout and the generator, deployment, and the rules for the checks) and in
[`site/DESIGN.md`](../../../site/DESIGN.md) (the design rules, the homepage
direction, the rules for code and lists on a phone, and
[Site design acceptance](../../../site/DESIGN.md#site-design-acceptance)).
The sections that moved there are replaced below by a link to their new
place; the decisions of section 7 that still hold are given there as the
reasons of their rules. The rest of this file records the plan: the state
of the old site, the tools compared, the steps and their pull requests,
the dated iterations of the home page and the sources read.

The record of the steps: decided on 2026-10-15 (section 7); the visual choices of step 2
(2026-10-19) were replaced by the rebrand of 2026-12-08, whose rules are
in `site/DESIGN.md` (section 4). The decisions of 2026-12-08 on the site as the
site of a middleware OSS, and the handover of the site, are in the archived
[site-middleware-oss.md](site-middleware-oss.md). The current homepage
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
([Pillar F](https://github.com/matsumotory/ngx_mruby/blob/438323e54f29fea9f5bd4046fc094bc2768ff738/docs/proposals/v3-plan.md#pillar-f-documentation-site-examples-video)), with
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
[v3-plan section 7](https://github.com/matsumotory/ngx_mruby/blob/438323e54f29fea9f5bd4046fc094bc2768ff738/docs/proposals/v3-plan.md#7-decisions-made-by-the-owner-on-2026-10-03-2026-10-04-and-2026-10-15)).
Japanese readers exist (two of the three external articles in
[docs/use_case](../../use_case/README.md) are in Japanese), yet on `next` at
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
   frees the global variables table; [v3-plan 2.1](https://github.com/matsumotory/ngx_mruby/blob/438323e54f29fea9f5bd4046fc094bc2768ff738/docs/proposals/v3-plan.md#21-code)
   says only `mrb->exc` is cleared and globals persist in a worker.
3. **Stale content.** The install page lists `mruby-redis` and
   `mruby-memcached` as default gems, which
   [build_config.rb](../../../build_config.rb) comments out, and starts with a
   2019 Docker image that needs a Docker Hub account. A use case relies on
   `mruby_output_filter`, now a configuration error. One external article
   answers 404. [v3-plan 2.4](https://github.com/matsumotory/ngx_mruby/blob/438323e54f29fea9f5bd4046fc094bc2768ff738/docs/proposals/v3-plan.md#24-documentation) lists more.
4. **Coverage.** The `ngx_command_t` tables in `src/` hold 42 directives:
   32 in `ngx_http_mruby_module.c`, 1 in `ngx_http_mruby_upstream.h` and 9
   in `ngx_stream_mruby_module.c`. 13 of them have no section heading in
   [docs/directives](../../directives/README.md): `mruby_cache` and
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

Moved to [Kinds of page and routes](../../../site/README.md#kinds-of-page-and-routes) in `site/README.md`.

### 3.2 Site map

Japanese pages have the same paths under `/ja/`. The header has six links:
Docs, Agent proxy, Releases, Security, Contributing, GitHub.
`docs/proposals/` stays on GitHub only. The header of the site today, with
three section links and the menu, is in "Components and interactions" of
[`site/DESIGN.md`](../../../site/DESIGN.md#components-and-interactions).

| Path | One line | Built from | New writing |
|---|---|---|---|
| `/` | what it is, who it is for, one example with its real output, three ways in | `README.md`; the example from a test that CI runs (3.3, item 8, which no page shows now) | the definition (3.3); the example's test |
| `/start/` | run nginx with a Ruby handler in Docker, then change it | install 5-A to 5-C | `compose.yaml` and the walk-through |
| `/guides/install/` | images and packages once Pillar D ships them, dynamic module, build from source | [docs/install](../../install/README.md) | tested versions table |
| `/guides/<task>/` | one task per page: access control, routing, rate limit, observability with `ngx_otel_module`, certificate lookup, TCP and UDP | [docs/use_case](../../use_case/README.md), `test/conf/` | rate limit, observability, certificate lookup; a sample per page and per use case (3.5) |
| `/guides/agent-proxy/` | what Ruby decides and what nginx relays for LLM agent traffic | [v3-plan section 4](../v3-plan.md#agent-proxy-the-v3-use-case), [mock LLM upstream](../../test/README.md#mock-llm-upstream) | the page with three v3 diagrams and today's recipes as samples (3.5); the how-to once `examples/agent-proxy/` exists |
| `/reference/directives/` | syntax, context, phase and version per directive | [docs/directives](../../directives/README.md); later generated from `ngx_command_t` | missing and stream directives |
| `/reference/ruby/` | classes and methods | [docs/class_and_method](../../class_and_method/README.md); later YARD | missing methods |
| `/reference/build/` | configure options, default gems, tested nginx, mruby and OpenSSL | docs/install, `build_config.rb`, [test.yml](../../../.github/workflows/test.yml) | one version table; the build layout diagram (3.5) |
| `/concepts/` | the mruby VM per configuration and what lives across requests, phases and filters, async, the trust boundary | [v3-plan 2.1, 3.1](https://github.com/matsumotory/ngx_mruby/blob/438323e54f29fea9f5bd4046fc094bc2768ff738/docs/proposals/v3-plan.md#21-code) | all pages; four diagrams (3.5) |
| `/releases/` | changes per release, behavior changes first; branches; support periods | `docs/releases/` (#564), [Branch strategy](../../../README.md#branch-strategy) | the page; the v3 migration guide |
| `/security/` | private reporting, supported versions, trust boundary, advisories | [SECURITY.md](../../../SECURITY.md), [Pillar G](https://github.com/matsumotory/ngx_mruby/blob/438323e54f29fea9f5bd4046fc094bc2768ff738/docs/proposals/v3-plan.md#pillar-g-process) | the trust boundary |
| `/contributing/` | proposing a change, PR template, tests, agents and people, where to ask | [AGENTS.md](../../../AGENTS.md), [PR template](../../../.github/PULL_REQUEST_TEMPLATE.md), docs/test | `CONTRIBUTING.md` |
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
   ([v3-plan section 8](https://github.com/matsumotory/ngx_mruby/blob/438323e54f29fea9f5bd4046fc094bc2768ff738/docs/proposals/v3-plan.md#8-verification-before-implementation)).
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
   [docs/test](../../test/README.md#add-a-test-as-a-fragment-and-a-case-file)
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

Moved to [Versions and languages](../../../site/README.md#versions-and-languages) in `site/README.md`.

### 3.5 Diagrams and samples

Moved to [Diagrams and samples](../../../site/README.md#diagrams-and-samples) in `site/README.md`.

## 4. Visual direction

[`site/DESIGN.md`](../../../site/DESIGN.md) is the single source of the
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

The other sections of this file cite the numbers of this section. The
comments in `site/` and `AGENTS.md` name the sections of `site/DESIGN.md`
instead. The numbers map to these sections:

| Cited as | Now in `site/DESIGN.md` |
|---|---|
| 4.1, 4.2 (the owner's sites and what the site inherits) | "Reference observations", and the rules themselves in its other sections |
| 4.3 (the tone), 4.11 (what is forbidden) | "Direction and reader", "Color and typography" (no gradients, shadows, glows or textures, no line on one side of a box) |
| 4.4 (type), 4.12 item 2 (Geist Mono) | "Color and typography"; a Latin name inside Japanese text in "Code, identifiers and lists that read the same on a phone" |
| 4.5 (spacing and radii), 4.12 item 3 | "Layout"; the radii in "Components and interactions" |
| 4.6 (color), 4.7 (light and dark), 4.12 item 1 | "Color and typography" |
| 4.8 (motion) | "Components and interactions" |
| 4.9 (narrow screens) | "Layout" (phones), "Color and typography" (Japanese text), "Code, identifiers and lists that read the same on a phone"; its table sentence of 2026-10-31 is replaced by the table rule of "Components and interactions" (a table scrolls in its own container) |
| 4.10 (header, footer, language link, badges) | "Components and interactions"; the footer in "Reading order" |
| 4.12 item 4 (how cyber: the means of 4.3) | "Direction and reader", "Color and typography" |
| 4.12, closing rule (specimens and screenshots are not committed or attached) | "Acceptance and evidence" |

The open work on the design that this section listed was settled when the
file was archived:

- Measuring again with Schibsted Grotesk the widths at which the section
  links of the header fit and the caps of the home heading: dropped. The
  faces of 2026-12-08 replaced Schibsted Grotesk ("Color and typography"
  in `site/DESIGN.md`); the header now holds three section links from
  72rem, which `check-css.mjs` checks in the built CSS, and
  `check-styles.mjs` checks at 1440 px that every item of the header fits
  on one line inside it, and the line count of the home heading.
- The section on the AI gateway of the home page: done. #956 rebuilt the
  site around the AI gateway direction, and #960 shortened the home page
  to the current capabilities, one quick start and the documentation
  ("Homepage direction adopted on 2026-12-08" in `site/DESIGN.md`).
- The indicator of where a documentation page works in the request (a
  phase indicator for pages of one phase), proposed in the rebrand survey
  and not built: moved to the queue of `docs/HANDOFF.md`.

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

Moved to [Code, identifiers and lists that read the same on a phone](../../../site/DESIGN.md#code-identifiers-and-lists-that-read-the-same-on-a-phone) in `site/DESIGN.md`.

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

Moved to [Repository layout and the generator](../../../site/README.md#repository-layout-and-the-generator) in `site/README.md`.

### 5.3 Deployment and previews

Moved to [Deployment and previews](../../../site/README.md#deployment-and-previews) in `site/README.md`.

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
[the v3 plan's step 6](https://github.com/matsumotory/ngx_mruby/blob/438323e54f29fea9f5bd4046fc094bc2768ff738/docs/proposals/v3-plan.md#6-order-of-work-decided-2026-10-03-the-priority-paragraph-and-steps-2-4-7-and-8-amended-2026-10-04)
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
guide and [proposal](../edge-control.md) define boundaries and acceptance.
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
glossary](../../glossary.md) holds the terms with their sources.

Japanese text writes AIゲートウェイ, MCPゲートウェイ, AIアプリケーション,
エージェント, モデル, モデルAPI, リクエスト, AIクローラー and ボット in
katakana, keeps identifiers (MCP, A2A, API, log handler, JSON field names
such as `model`) in English, and names Messages API and Responses API in
full; [用語集](../../ja/glossary.md) holds the rule. The home heading is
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
| [README.md](../../../README.md) | 124 | badges, links to `tree/master/docs`, the branch table, a tagline, two samples, the 2014 benchmark, a paper abstract |
| [docs/README.md](../../README.md) | 76 | a copy of the 2018 wiki home page, "Welcome to ngx_mruby Wiki", with a Travis badge |
| [docs/install](../../install/README.md) | 521 | a Docker trial on a 2019 image; the build from source, with nginx 1.15.6 and OpenSSL 1.0.2g in the examples |
| [docs/directives](../../directives/README.md) | 509 | the directive reference |
| [docs/class_and_method](../../class_and_method/README.md) | 1,641 | the Ruby API reference |
| [docs/use_case](../../use_case/README.md) | 311 | seven examples, three external articles |
| [docs/test](../../test/README.md) | 1,066 | the test harness, sanitizers, mock LLM upstream, soak test, callgrind comparison; starts without a heading |
| [docs/DEVELOPMENT.md](../../DEVELOPMENT.md) | 88 | Vagrant on Ubuntu 18.04, subtree updates |
| [SECURITY.md](../../../SECURITY.md) | 56 | supported versions, private reporting |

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

Moved to [Reading the planned use cases](../../../site/DESIGN.md#reading-the-planned-use-cases) in `site/DESIGN.md`.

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

Moved to [Homepage direction adopted on 2026-12-08](../../../site/DESIGN.md#homepage-direction-adopted-on-2026-12-08) in `site/DESIGN.md`.

### Site design acceptance

Moved to [Site design acceptance](../../../site/DESIGN.md#site-design-acceptance) in `site/DESIGN.md`.

### Layout and type hierarchy

Moved to [Layout and type hierarchy](../../../site/DESIGN.md#layout-and-type-hierarchy) in `site/DESIGN.md`.

### Sharing and README identity, 2026-10-29

Moved to [Sharing and README identity](../../../site/DESIGN.md#sharing-and-readme-identity) in `site/DESIGN.md`.

### Complete API names in search, 2026-10-30

Moved to [Complete API names in search](../../../site/README.md#complete-api-names-in-search) in `site/README.md`.

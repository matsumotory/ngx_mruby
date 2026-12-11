# Proposal: the site as the site of a middleware OSS (2026-12-08)

Status: archived. The rebuild that this handover asked for is merged and
deployed: [#956](https://github.com/matsumotory/ngx_mruby/pull/956) (merged
on 2026-12-08, deployed by the run of `site.yml` on its merge),
[#959](https://github.com/matsumotory/ngx_mruby/pull/959) (2026-12-08) and
[#960](https://github.com/matsumotory/ngx_mruby/pull/960) (2026-12-11 JST).
The open questions of 3.5 are settled by the later decisions of 2026-12-08:
the specialization of v3 in the AI gateway, the palette and faces of
`site/DESIGN.md`, the shared dictionary inside the usage-budget example, and
the roadmap as a brief entry ([homepage direction](../../../site/DESIGN.md#homepage-direction-adopted-on-2026-12-08)
and `AGENTS.md` "Presenting v3"). The working procedure of section 7 is in
[Site design acceptance](../../../site/DESIGN.md#site-design-acceptance). The survey and
measurements below remain the record of the handover.

This document hands the site over. It collects the requirements for the site
since 2026-10-04, what was found wrong on 2026-12-08 after the rebrand
went live, measurements of the live site, a survey of the home pages of
twelve middleware projects, what is known about who uses ngx_mruby and how,
and the state of the work. The rules of the repository (AGENTS.md,
`docs/HANDOFF.md`, `site/DESIGN.md`, [the site proposal](site.md)) still
apply; where this document says that a rule of `site/DESIGN.md` no longer
holds, this document wins until the pull request that rebuilds the site
rewrites `site/DESIGN.md`.

## 1. The requirements for the site, by date

Each line summarizes a decision recorded in "Decisions" of
`docs/HANDOFF.md`, in "Presenting v3" of AGENTS.md or in the introduction of
[the site proposal](site.md); the requests of 2026-12-07 that no record held
before (the AI gateway as a topic of v3, the survey of design skills) are
recorded here; the uses that v3 aims at are listed in
[edge-control.md](../edge-control.md), and the rule that public text names no
product of the owner's other businesses is recorded here. Lines marked "superseded" no longer hold after the decisions
of 2026-12-08 (section 2).

- 2026-10-04: rebuild the introduction site, unchanged since 2020, as part of
  the documentation work of the v3 plan; a design slightly cyber and leaning
  towards open source software and technology, with the design quality of
  the owner's other sites as the bar ([site.md](site.md), introduction).
- 2026-11-01: build the site with Astro and the repository's own components,
  without Starlight; the phone layout is designed at 402 px. Show the uses
  that v3 aims at (MCP gateway and authorization, failover between model
  APIs, control of AI crawlers and bots), apart from what works now. Public
  text names no product of the owner's other businesses.
- 2026-11-02: review the whole home page (hero, section introductions, uses,
  local trial, documentation links, footer); each content role gets one
  readable width, alignment and spacing; no promotional language; judge on
  rendered desktop and phone pages, not on checks alone. Japanese uses
  katakana for the terms in `docs/ja/glossary.md`. The h1 of the hero is
  "AIアプリケーションの認証と転送をRubyで制御する。" / "Authenticate and route
  AI applications with Ruby." (see 3.5).
- 2026-11-25: present v3 so that users see what it gives now and where it is
  heading, and do not conclude that 2.x is enough; this is about how the
  work is shown, not its order.
- 2026-11-27: no Japanese heading (h1 to h4) ends with a last line of one
  or two characters; body text, lists, captions and table cells may. The
  size and the measure are adjusted first, then a few characters are
  reworded; no forced break.
- 2026-12-06: each capability that only v3 has is explained on its own; the
  shared dictionary in a section of its own directly below the hero
  ("Presenting v3" in AGENTS.md). Still in force; whether the rebuilt home
  page keeps that section is question 3 of 3.5.
- 2026-12-07: write the AI gateway (routing between Anthropic's Messages API
  and OpenAI's Responses API) as something v3 makes possible; check the
  providers' terms and brand rules before a sample names their APIs or
  clients, and name no product in a heading; "shared dict" in Japanese
  ("shared dictionary" in English); colors are decided with the owner and
  written in `site/DESIGN.md` before they are built; survey current
  technical sites and design skills, and avoid patterns that come from habit
  (cards with a one-sided accent bar, glows, gradients); the purpose of the
  design is that a reader reads from the top down along one obvious path and
  understands ngx_mruby well enough to use it, and the design should not be
  the median of other sites. Also decided that day and superseded on
  2026-12-08: the hero's primary button "try it locally", and a short traced
  example in the first screen. Still in force: a few representative planned
  uses on the home page with a link to the full list (see question 4 of
  3.5), Schibsted Grotesk for English text and the ruby accent (see 3.5).
- 2026-12-08, morning: the design of prototype v4 is the design of the site
  (#946). Superseded in part by section 2 the same day.
- 2026-12-08: the handler of nginx's log phase is "logハンドラ" in Japanese;
  "log handler" stays in English only in the name of the kind of traffic
  「log handlerのテレメトリ」 (#952).

## 2. The decisions of 2026-12-08

Taken after the rebranded home page went live. They replace the decisions
above where they differ.

1. ngx_mruby is middleware, and its site is the site of a middleware OSS,
   not a product landing page. The site is designed from what its users need
   and how they use ngx_mruby (section 6), and from the sites of comparable
   middleware projects (section 5). A section that invites the reader to try
   the software "without an API key" does not belong on it.
2. No demo whose meaning the reader has to work out, and no control that the
   reader has to operate: the short traced example of the first screen, the
   marks that follow a value (dashed box, red bold) with their legend, and
   the model switch of the routing example go. Every page reads from the top
   without interaction.
3. The hero is rebuilt: short, with clean layout and spacing.
4. The layout of the whole site is rebuilt: text no longer sits in a narrow
   column at the left of wide code; sections share their edges; the section
   of planned uses and the other sections read at a comfortable width.
5. The footer is rebuilt as a proper site footer: a full-width band under a
   rule, with the project's name and a short description, a few columns of
   links under headings (documentation, project, community and legal), and a
   closing line (copyright, license).
6. Versions are named so that the line is clear. In Japanese, the lines are
   「v2系」 and 「v3系」 (「安定版のv2系」, 「開発中のv3系」), and a release is
   written with a leading v (v2.7.20, v3.0.0-beta.1). In English, "v2" and
   "v3" and v-prefixed releases. "3.0" or "2.7" alone does not name a line.
   The pages other than the home page are changed by a separate pull request
   (branch `claude/version-naming`); the rebuilt home page follows the same
   rule.
7. What the home page shows large: a quick install, what ngx_mruby can do,
   and samples.
8. The site's structure, layout, design and text are done by Codex; Claude
   works on the software.

## 3. Proposal: structure and layout

### 3.1 The home page, from the top

The section of the shared dictionary stays directly below the hero, before
item 2, unless the owner decides otherwise (question 3 of 3.5); if it
stays, item 3 links to it instead of repeating it.

1. Hero: the name; one sentence that says what ngx_mruby is (an nginx
   module, static or dynamic, for unpatched nginx, that runs Ruby (mruby) in
   the HTTP phases, the header and body filters, the TLS handshake and the
   stream module: the Ruby counterpart of lua-nginx-module; see 3.5); two
   buttons, install and documentation; one line of versions that leads with
   the stable line (v2, v2.7.20, for production) and then the line in
   development (v3, v3.0.0-beta.1), with links to their notes and the
   supported nginx versions.
2. Quick install, large, as real commands that work: for v2, the line that
   runs in production, how to build ngx_mruby into your own nginx as a
   static or a dynamic module, with the nginx versions it supports and where
   the mrbgems are chosen (`build_config.rb`); for v3, the official images
   on GitHub Container Registry (`ghcr.io/matsumotory/ngx_mruby`, from
   v3.0.0-beta.1 on, with a tag per release, nginx version and base image,
   Debian or Alpine; a daily check rebuilds the images of the newest v3
   tag and of the newest v3 tag without a pre-release part when the
   official nginx image changes; see "Installing the image" in
   `docs/install/README.md` and "Image rebuilds" in
   `docs/releases/README.md`) next to the build from source. v2 has no image, and no distribution ships ngx_mruby.
3. What it can do: one line per use, in the order of section 6, each linked
   to its guide: a TLS certificate chosen per server name at the handshake;
   the backend chosen per request from a store or an API; logic that
   nginx.conf cannot express (redirect tables, cache rules, headers and
   cookies); access control in front of an application; stream (TCP and
   UDP) backend choice and checks; values counted in the log phase. Then
   what v3 adds (the shared dictionary, waits through nginx, JSON request
   bodies, event filters for streamed responses).
4. Samples: three or four real, short pairs of `nginx.conf` and Ruby for the
   proven jobs (the certificate per server name, the backend choice, the
   access check, a redirect or header rule), each with one or two sentences,
   no marks, no legend, no interaction, linked to the tests that run them.
5. v2 and v3: which line to use (v2 for production, v3 in development), the
   supported nginx versions, how the per-worker state works and what blocks
   (one sentence and a link), and what v3 adds, short, with links to the
   release notes and the guides; the planned uses as the decision of
   2026-12-07 has them (a few representative items and a link), unless the
   owner decides otherwise (question 4 of 3.5).
6. The way into the documentation: getting started, install, directives, the
   Ruby API, guides, releases.
7. The footer of decision 5.

### 3.2 Layout rules

- One container for the header, every section and the footer: the same left
  and right edges, centered on wide screens.
- Text and code share a width, or sit side by side in two columns; text is
  never a narrow column next to code that runs the full width.
- One spacing scale and few text roles, used everywhere; checked on the
  rendered pages at 1440 and 2000 px and at 402 px.
- The documentation pages follow the same rule for the width of text and
  code.

### 3.3 What goes

`HeroTrace.astro` with the trace marks and their legend; the model switch of
`AgentFlow.astro` and its motion `route-confirm`; the section on trying the
software without an API key as a section of its own (its commands join the
quick install); the walkthrough of the AI gateway that #953 proposed (closed;
its branch `claude/home-ai-gateway` holds material that can move to the
agent-proxy guide). The section of the shared dictionary and the planned
uses stay or change by questions 3 and 4 of 3.5.

### 3.4 What `site/DESIGN.md` says that no longer holds

"Signature: follow one value through a request", "Traced example", the order
of "Home page" (apart from the section of the shared dictionary and the
planned uses, questions 3 and 4 of 3.5), the exception `route-confirm` in
"Motion", and the widths
where they put text at a narrower measure than the code beside it. The pull
request that rebuilds the site rewrites them and records the change in
"Decisions" of `docs/HANDOFF.md`.

### 3.5 Questions for the owner before the build

1. The h1 of the hero (decision of 2026-11-02) defines ngx_mruby by AI
   applications, and the first paragraph places it between an AI
   application and a model API. Section 6 found no user who uses or asks
   for it that way; its users choose certificates, backends and rules in
   nginx with Ruby. Proposal: the hero says what ngx_mruby is (item 1 of
   3.1), and the AI gateway is one of the things v3 adds, explained in its
   guide. The owner decides, since it changes the decision of 2026-11-02
   and the place of the AI gateway in how v3 is presented.
2. The colors (cool steel neutrals, ruby accent) and the faces (Schibsted
   Grotesk, Geist Mono, Hiragino and Noto Sans JP) were not part of the
   findings of 2026-12-08. They stay unless the owner decides otherwise;
   changes go through `site/DESIGN.md` first.
3. The section of the shared dictionary directly below the hero (decision
   of 2026-12-06, "Presenting v3" in AGENTS.md): does it stay, or does the
   shared dictionary become one item of what v3 adds, with one of the
   samples? Today the section holds the full example that was found hard to
   read on 2026-12-08. If it changes, the pull request also changes
   "Presenting v3" in AGENTS.md and records the change in "Decisions".
4. The planned uses on the home page (decision 2 of 2026-12-07: a few
   representative items and a link to the full list): do they stay, or do
   they become one line and a link? The section was found hard to read at
   wide screens; the layout rules of 3.2 apply either way.

## 4. Measurements of the live site (2026-12-08)

Chromium at 1440 x 900 and 2000 x 1100, WebKit at 402 x 874, `/ja/` at
`095c058c2`.

- At 1440 px, the text and headings of the home page start at x = 204 and are
  608 px wide; code blocks and the footer are 1032 px wide. At 2000 px the
  same sizes start at x = 484.
- The short traced example at 402 px (dark): seven groups in a box 362 px
  wide and 613 px high; three text sizes (14.48, 15.51, 16.55 px) and two
  colors; gaps of 4 and 12 px mixed; labels at x = 0 and the code's label at
  x = 16; the dashed box of the table heading runs past the left edge; the
  third result row puts its body on a line of its own.
- The footer is one block: a sentence, the author, links to the documents,
  releases, security, glossary, GitHub, the license, the languages and the
  JSON index, and the date of the last update.

## 5. Survey: the home pages of twelve middleware projects (2026-12-08)

Read at 1440 px (Chromium) and 402 px (WebKit): nginx, OpenResty, Tengine,
Caddy, Envoy, Traefik, HAProxy, Varnish, H2O, Apache APISIX, Valkey, Angie.

- None of them has a demo to work out, a traced example or a control that the
  reader must operate to understand the software. What moves or responds is
  incidental: tabs that pick the platform of install commands and copy
  buttons (Varnish), a looping video, a live star counter and a scrolling
  wall of quotes (Caddy), carousels of participants or reviews (Valkey,
  Traefik), a toggle on a version table (HAProxy), links to demo videos or
  hosted demos (Traefik, HAProxy), and a decorative background (Tengine).
- The hero is short: the name, one sentence on what the software is, one or
  two buttons (get started, install or download, documentation), and on some
  a version or release line in or directly below the hero (Envoy, Traefik,
  Valkey).
- Install is a button or link in the hero (Envoy, Valkey, Caddy, APISIX), or a
  section with real commands per platform (Varnish: Docker, Kubernetes, DEB,
  RPM).
- What the software does is a short list, one line per item, linked to the
  documentation (Varnish, H2O, Tengine), short cards and a list of one or
  two sentences per item (Envoy), or prose of a few paragraphs (nginx,
  OpenResty).
- Samples, where there are any, are real configuration files of 4 to 35
  lines with one or two sentences each (Varnish, Caddy).
- Release news and the supported lines are near the top on several of them
  (nginx, HAProxy, Valkey, Angie), which tells a visitor that the project is
  alive.
- Closest to ngx_mruby in kind: H2O (a web server scriptable with mruby: a
  short introduction, a list of key features, and tabs for Install, Configure
  and FAQ) and Varnish (hero, what it is, how it works with one diagram, a
  short list of features, performance, install commands, one configuration
  sample, help).

## 6. Who uses ngx_mruby, for what, and how (research of 2026-12-08)

From the repository's issues and pull requests, Japanese articles and
engineering blogs (2014 to 2021), talks and a peer-reviewed paper on
certificates loaded at the handshake (J. Inf. Process. 27, 2019), English
usage and public configurations, and the documentation of the
alternatives. Company names are left out of this document; the write-ups
are public, but naming users on the site is a separate decision.

Who:

- Infrastructure and SRE engineers who already run nginx in front of their
  service, mostly at Japanese web hosting, SaaS and e-commerce companies,
  most of them multi-tenant with customers' own domains.
- Platform vendors that compile ngx_mruby into the nginx they ship, so
  their own users never touch it.
- Ruby and Rails operators abroad with the same multi-tenant problems, and
  people who came from OpenResty and prefer Ruby.
- A niche: in a census of 23,643 public nginx configurations (collected
  2026-11-27), mruby directives appear in at most 3 (130 for
  lua_shared_dict, 58 for js_import); most deployments are in private
  infrastructure (inference). No issue, talk, article or public
  configuration uses or asks for ngx_mruby as an AI or model-API gateway.

What for, ranked by the evidence:

1. A TLS certificate chosen per server name at the handshake, for thousands
   to millions of customer domains, without a reload
   (`mruby_ssl_handshake_handler`, `Nginx::SSL`, a store opened in
   `mruby_init_worker`). The most written-up use, and the subject of the
   paper (20,000 certificates in about 3 GB against about 50 GB preloaded).
   nginx itself has taken variables in `ssl_certificate` since 1.15.9 and
   has `ssl_certificate_cache` since 1.27.4, so the simple case no longer
   needs a script; the lookup in a store, the fallback and the logic still
   do (inference).
2. The backend chosen per request from a store or an API, without a reload
   (`mruby_set $backend` with `proxy_pass`, `Nginx::Upstream`). The first
   example of the README since 2013.
3. Logic that nginx.conf cannot express: large redirect and rewrite tables,
   cache rules per customer, headers and cookies (`mruby_set` feeding
   `proxy_cache_bypass`, `mruby_post_read_handler`, header filters).
4. Access control in front of existing applications (`mruby_access_handler`
   with sessions, tokens, Basic authentication, webhook signatures).
5. Smaller: stream (TCP and UDP) backend choice and checks, counters in the
   log phase, a small content service carved out of an application.

How they get it and what goes wrong:

- They build it from source into their nginx (`./build.sh`, or
  `./configure`, `make build_mruby` and `--add-module`), or as a dynamic
  module when other third-party modules complicate a static build; some
  build their own RPM and DEB packages. No distribution ships it, no
  release has a binary. v2 has no image (the image on Docker Hub, last
  updated in 2019, is not maintained); the v3 pre-releases publish official
  images on GitHub Container Registry, which the write-ups predate.
- Building against a given nginx, OpenSSL or OS version is the largest or
  second-largest group of issues; the most viewed paths of the repository
  are the releases, the tags and `nginx_version`. Then: the semantics of
  responses, blocking I/O in handlers, state per worker, testing the Ruby
  code, `nginx -t` not catching errors in Ruby, and keeping up with mruby.

What the documentation and the site need to give them, in order (inference
from the above and from how lua-nginx-module, njs, Envoy's Lua filter and
HAProxy's Lua document themselves):

1. One sentence on what it is (3.1, item 1).
2. Which line to use (v2 for production, v3 in development) and the
   supported nginx versions.
3. How to build it into your nginx, static and dynamic, with notes on
   OpenSSL and on choosing mrbgems.
4. The hooks at a glance: nginx phase to directive, with the names of
   lua-nginx-module and njs for readers who compare.
5. The execution model: one `mrb_state` per worker shared by its requests,
   what survives between requests, what blocks and what waits through
   nginx.
6. Recipes for the proven jobs of the list above, each with nginx.conf and
   Ruby.
7. The directive reference and the Ruby API reference, linked from the top.
8. Testing the scripts, the measured cost, and safety notes.
9. Release notes with the behavior changes before upgrading, and v2 and v3.
10. A fair comparison with OpenResty, njs and H2O's mruby: Ruby, no JIT, no
    cosocket-style client, the same per-worker state as OpenResty, HTTP and
    stream in one module, distribution as source. Asked for in issues.

What the home page of 2026-12-08 gets wrong for these readers: it defines
ngx_mruby by AI applications; the words "certificate" and "handshake" do
not appear on the English home page; it leads with demos on mock services
and a trial that needs no provider key; it sends readers to the pre-release
first, while production runs the stable line; it says nothing on building,
supported versions, the execution model or the comparison; it gives space
to uses that are still being designed and to the internals of the tests.

What stays off the home page: an AI-gateway framing as the definition;
demos on mock providers; long test configurations; the pre-release as the
entry point; the table of instruction counts as a headline (it compares two
ngx_mruby releases and belongs in the release notes); company names or
logos; speed claims against Lua (the only head-to-head figure is a
hello-world run of 2014, and mruby has no JIT). The section of the shared
dictionary and the planned uses keep the place that the decisions of
2026-12-06 and 2026-12-07 give them until questions 3 and 4 of 3.5 are
settled.

## 7. How the work proceeds

- The home page and the page layout are built on a branch; screens at 1440
  and 2000 px and at 402 px, light and dark, are shown to the owner, and the
  pull request is merged only after the owner approves them.
- Local checks before the pull request is marked ready: `npm run check:ci` in
  `site/`, `check-japanese-lines` with Hiragino and with Noto Sans JP, and the
  checks that AGENTS.md lists for the files that change.
- The pull request rewrites `site/DESIGN.md` for the rebuilt site and records
  the change in "Decisions" of `docs/HANDOFF.md`, with dates and reasons.
- Public text names no product of the owner's other businesses and no local
  path.

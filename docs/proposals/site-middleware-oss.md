# Proposal: the site as the site of a middleware OSS (2026-12-08)

Status: in progress. The owner's decisions of 2026-12-08 (section 2) are
adopted; the structure and layout of section 3 are a proposal that the owner
approves on rendered screens before anything is merged. Owner of the work:
Codex (the site's structure, layout, design and text); Claude works on the
software. Next action: read sections 1 to 6, settle the two questions of 3.5
with the owner, then build the home page and the page layout on a branch and
show the screens. Waits for: nothing.

This document hands the site over. It collects what the owner asked for
since 2026-10-04, what the owner found wrong on 2026-12-08 after the rebrand
went live, measurements of the live site, a survey of the home pages of
twelve middleware projects, what is known about who uses ngx_mruby and how,
and the state of the work. The rules of the repository (AGENTS.md,
`docs/HANDOFF.md`, `site/DESIGN.md`, [the site proposal](site.md)) still
apply; where this document says that a rule of `site/DESIGN.md` no longer
holds, this document wins until the pull request that rebuilds the site
rewrites `site/DESIGN.md`.

## 1. The owner's instructions on the site, by date

Each line summarizes a decision recorded in "Decisions" of
`docs/HANDOFF.md` or in "Presenting v3" of AGENTS.md. Lines marked
"superseded" no longer hold after the decisions of 2026-12-08 (section 2).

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
- 2026-11-27: no Japanese block ends with a last line of one or two
  characters; the writer rewords, no forced break.
- 2026-12-06: each capability that only v3 has is explained on its own; the
  shared dictionary in a section of its own below the hero (superseded in
  part: the home page follows section 3 now, and the shared dictionary is one
  item of what v3 adds, explained in its guide).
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
  example in the first screen. Kept: Schibsted Grotesk for English text and
  the ruby accent (see 3.5).
- 2026-12-08, morning: the design of prototype v4 is the design of the site
  (#946). Superseded in part by section 2 the same day.
- 2026-12-08: the handler of nginx's log phase is "logハンドラ" in Japanese;
  "log handler" stays in English only in the name of the kind of traffic
  「log handlerのテレメトリ」 (#952).

## 2. The owner's decisions of 2026-12-08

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

1. Hero: the name; one sentence that says what ngx_mruby is (an nginx module
   that embeds mruby so that nginx's processing can be written in Ruby); two
   buttons, install and documentation; one line of versions (stable v2,
   v2.7.20; v3 in development, v3.0.0-beta.1, with links to their notes).
2. Quick install: building nginx with ngx_mruby (static and dynamic module),
   and the Docker route, as real commands that work, large.
3. What it can do: one line per use, in the order that section 6 supports,
   each linked to its guide (for example certificates chosen at the SSL
   handshake, access control, choosing the upstream, header and body
   changes, TCP and UDP with the stream module, and in v3 the shared
   dictionary, JSON request bodies, event filters for streamed responses and
   the parts of an AI gateway).
4. Samples: three or four real, short pairs of `nginx.conf` and Ruby from the
   tests or `examples/`, each with one or two sentences, no marks, no legend,
   no interaction.
5. v2 and v3: support, state, and what v3 adds, short, with links to the
   release notes and the guides; planned uses as one line and a link.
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
agent-proxy guide); the list of planned uses on the home page beyond one line
and a link.

### 3.4 What `site/DESIGN.md` says that no longer holds

"Signature: follow one value through a request", "Traced example", the order
of "Home page", the exception `route-confirm` in "Motion", and the widths
where they put text at a narrower measure than the code beside it. The pull
request that rebuilds the site rewrites them and records the change in
"Decisions" of `docs/HANDOFF.md`.

### 3.5 Questions for the owner before the build

1. The h1 of the hero (decision of 2026-11-02) speaks of AI applications.
   Does it stay, or does the hero say first what ngx_mruby is, as the sites
   of section 5 do? The rebuild proposes a sentence and asks.
2. The colors (cool steel neutrals, ruby accent) and the faces (Schibsted
   Grotesk, Geist Mono, Hiragino and Noto Sans JP) were not part of the
   findings of 2026-12-08. They stay unless the owner decides otherwise;
   changes go through `site/DESIGN.md` first.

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
  reader must operate. The only moving parts are tabs that pick the platform
  of install commands (Varnish), a looping video (Caddy) and a decorative
  background (Tengine).
- The hero is short: the name, one sentence on what the software is, one or
  two buttons (get started, install or download, documentation), often a
  version or release line (Envoy, Valkey, Varnish).
- Install is a button or link in the hero (Envoy, Valkey, Caddy, APISIX), or a
  section with real commands per platform (Varnish: Docker, Kubernetes, DEB,
  RPM).
- What the software does is a short list, one line per item, linked to the
  documentation (Varnish, Envoy, H2O, Tengine), or prose of a few paragraphs
  (nginx, OpenResty).
- Samples, where there are any, are real configuration files of 5 to 35
  lines with one or two sentences each (Varnish, Caddy).
- Release news and the supported lines are near the top on several of them
  (nginx, HAProxy, Valkey, Angie), which tells a visitor that the project is
  alive.
- Closest to ngx_mruby in kind: H2O (a web server scriptable with mruby: a
  short introduction, a list of key features, and tabs for Install, Configure
  and FAQ) and Varnish (hero, what it is, how it works with one diagram, a
  short list of features, performance, install commands, one configuration
  sample, help).

## 6. Who uses ngx_mruby, for what, and how

Research in progress (2026-12-08), from the repository's issues and pull
requests, Japanese articles and engineering blogs, talks and papers, English
usage and public configurations, and the comparison with OpenResty, njs and
other alternatives, each with its sources. The summary is added here before
this document is merged; the order of item 3 of 3.1 and the choice of
samples follow it.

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

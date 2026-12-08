---
version: alpha
name: ngx.mruby.org
description: >-
  An open-source nginx module specializing in the application control
  layer of AI gateways. A readable neutral palette, system sans-serif,
  Noto Sans JP and system monospace support installation, capabilities
  and static configuration examples.
colors:
  primary: "{colors.light.accent}"
  light:
    bg-primary: "#ffffff"
    bg-tertiary: "#f5f5f6"
    text-primary: "#202124"
    text-muted: "#53565d"
    accent-text: "#a41537"
    accent: "#a41537"
    border-strong: "#73757b"
    border: "#d9dadd"
    code-mark: "#fbeef1"
    decision: "#e9e9ed"
    button-bg: "#a41537"
    button-text: "#ffffff"
    code-keyword: "#175987"
    code-string: "#26653b"
    code-number: "#7d4d0b"
    code-name: "#5e3b9a"
  dark:
    bg-primary: "#151619"
    bg-tertiary: "#202226"
    text-primary: "#f4f4f5"
    text-muted: "#afb1b8"
    accent-text: "#f08ca2"
    accent: "#f08ca2"
    border-strong: "#858991"
    border: "#373a40"
    code-mark: "#33252b"
    decision: "#2c2f35"
    button-bg: "#a41537"
    button-text: "#ffffff"
    code-keyword: "#8cc6f0"
    code-string: "#8ed4a2"
    code-number: "#e8ba78"
    code-name: "#c6a8f0"
typography:
  en:
    h1:
      fontFamily: system-ui
      fontSize: 2rem
      fontWeight: 700
      lineHeight: 1.25
    h2:
      fontFamily: system-ui
      fontSize: 1.625rem
      fontWeight: 700
      lineHeight: 1.3
    h3:
      fontFamily: system-ui
      fontSize: 1.375rem
      fontWeight: 600
      lineHeight: 1.35
    body:
      fontFamily: system-ui
      fontSize: 1rem
      fontWeight: 400
      lineHeight: 1.6
    nav:
      fontFamily: system-ui
      fontSize: 0.9375rem
      fontWeight: 400
      lineHeight: 1.5
    caption:
      fontFamily: system-ui
      fontSize: 0.875rem
      fontWeight: 400
      lineHeight: 1.5
  ja:
    h1:
      fontFamily: Noto Sans JP
      fontSize: 1.625rem
      fontWeight: 700
      lineHeight: 1.4
    h2:
      fontFamily: Noto Sans JP
      fontSize: 1.375rem
      fontWeight: 700
      lineHeight: 1.4
    h3:
      fontFamily: Noto Sans JP
      fontSize: 1.125rem
      fontWeight: 600
      lineHeight: 1.4
    body:
      fontFamily: Noto Sans JP
      fontSize: 1rem
      fontWeight: 400
      lineHeight: 1.8
    nav:
      fontFamily: Noto Sans JP
      fontSize: 0.9375rem
      fontWeight: 400
      lineHeight: 1.7
    caption:
      fontFamily: Noto Sans JP
      fontSize: 0.875rem
      fontWeight: 400
      lineHeight: 1.7
  code:
    fontFamily: SFMono-Regular
    fontSize: 0.9375rem
    fontWeight: 400
    lineHeight: 1.5
rounded:
  none: 0px
  frame: 4px
  control: 8px
  pill: 999px
spacing:
  space-1: 4px
  space-2: 8px
  space-3: 12px
  space-4: 16px
  space-5: 24px
  space-6: 32px
  space-7: 48px
  space-8: 64px
  space-9: 80px
  gutter: 24px
  gutter-narrow: 20px
  measure: 38rem
  content-width-home: 1120px
  header-height: 64px
motion:
  state-change:
    duration: 150ms
    delay: 0ms
    timingFunction: ease
components:
  page:
    backgroundColor: "{colors.light.bg-primary}"
    textColor: "{colors.light.text-primary}"
  header:
    backgroundColor: "{colors.light.bg-tertiary}"
    textColor: "{colors.light.text-primary}"
    height: 64px
  link:
    textColor: "{colors.light.text-primary}"
  caption:
    textColor: "{colors.light.text-muted}"
    typography: "{typography.en.caption}"
  button-primary:
    backgroundColor: "{colors.light.button-bg}"
    textColor: "{colors.light.button-text}"
    rounded: "{rounded.control}"
    padding: 12px 24px
  code-block:
    backgroundColor: "{colors.light.bg-tertiary}"
    textColor: "{colors.light.text-primary}"
    typography: "{typography.code}"
    rounded: "{rounded.none}"
  code-line-deciding:
    backgroundColor: "{colors.light.decision}"
    textColor: "{colors.light.text-primary}"
  code-mark:
    backgroundColor: "{colors.light.code-mark}"
    textColor: "{colors.light.text-primary}"
  control:
    backgroundColor: "{colors.light.bg-primary}"
    textColor: "{colors.light.text-primary}"
    rounded: "{rounded.control}"
    height: 44px
  round-control:
    backgroundColor: "{colors.light.bg-tertiary}"
    textColor: "{colors.light.text-primary}"
    rounded: "{rounded.pill}"
    size: 44px
  status-badge:
    backgroundColor: "{colors.light.bg-primary}"
    textColor: "{colors.light.text-primary}"
    rounded: "{rounded.none}"
  aside:
    backgroundColor: "{colors.light.bg-primary}"
    textColor: "{colors.light.text-primary}"
    rounded: "{rounded.frame}"
---

# ngx.mruby.org design

This is the current design specification for the site, its home pages and
its documentation. The machine-readable values above match
`src/styles/tokens.css`; `scripts/check-design-md.mjs` checks them.

## Direction and reader

Adopted on 2026-12-08: ngx_mruby v3 specializes in the application
control layer of AI gateways. HTTP proxying is a foundation; the growing
need is to control how models, agents, MCP services and other AI application
components are combined. Ruby programmability explains how policies are
written, rather than being the main reason to choose the software.

The home page leads with that direction. The model API proxy is the first
implemented configuration toward it, not the whole definition of the
project. Readers operating AI applications should find installation,
working capabilities, short configuration examples and the references they
need. Existing nginx uses and stable v2 documentation stay accessible.

Sources of this direction are `docs/proposals/v3-plan.md` (purpose, agent
proxy and verification), `docs/proposals/edge-control.md` (purpose and
use-case ledger), the 2026-12-08 clarification recorded in
`docs/HANDOFF.md`, and the public
[beta.1 design and implementation report](https://research.sakura.ad.jp/blog/ngx-mruby-v3-beta1-report).
The historical usage survey in `docs/proposals/site-middleware-oss.md`
informs compatibility and supporting documentation; it does not replace
the adopted v3 direction with the priorities of past deployments.

## Reading order

1. A short hero states the AI gateway direction and describes what currently
   works. Installation and documentation are the primary destinations.
   Release metadata is a compact panel: aligned rows for the release line,
   development status, tag and documentation link; CI occupies a separate
   horizontal row. Avoid a paragraph of adjacent release links or a badge
   detached below its label. The current v3 pre-release is explicitly in development; stable v2 stays
   easy to find. Every release has a leading v; Japanese lines are v2系 and v3系.
2. Quick installation gives actual commands and distinguishes source builds,
   dynamic modules and the Docker example. Complete prerequisites and
   operating instructions belong in the installation guide.
3. Capabilities explain authentication and model selection, shared usage
   limits, streamed responses and observation, with links to the individual
   v3 guides. Describe the transport/policy division rather than promising
   unmeasured speed or a complete hosted gateway.
4. Three static nginx/Ruby pairs show relevant implemented mechanisms.
   Excerpts identify their source, test and full configuration. No switch,
   traced value, legend or demonstration must be operated to read the page.
5. Explain released versus development work and the next application-layer
   uses, including MCP, with a link to their design status. Do not present
   planned authorization, orchestration or API translation as available.
6. Group documentation destinations by the task they serve.
7. A full-width footer contains the project identity, headed link columns,
   metadata, and a closing copyright/license line.

No standalone “without an API key” section, performance leaderboard,
animated request walkthrough or model selection control belongs on the
home page. Ruby is shown as the small policy part of the implementation;
nginx owns transport and byte relay. AI planning and domain semantics stay
in the AI application and its services.

## Color and typography

The owner requested replacement of the steel palette and previous faces
on 2026-12-08 because they were difficult to read. Light mode now uses a
white page, near-black text and neutral gray surfaces. Dark mode uses a
neutral charcoal page and light text. A restrained ruby accent identifies
the primary action, current location and focus; it is not an annotation
system for code. All colors come from `tokens.css` in both themes.

English text uses the platform's `system-ui` sans-serif, then common system
faces. Japanese uses served Noto Sans JP first, then Hiragino Sans. Code
uses SFMono-Regular, Menlo, Consolas and the platform monospace fallback;
Japanese code text uses the Japanese faces. No external font URL is loaded.
The existing shared type roles remain: body 16px, navigation and code 15px,
captions 14px; English headings 32/26/22px and Japanese 26/22/18px. Text is
never made smaller to squeeze a block into its column. Body line heights
are 1.6 in English and 1.8 in Japanese; code is 1.5.

The home heading is a separate shared display role: at most 48px in
English and 40px in Japanese on desktop, 32px and 26px respectively on
phones. At 1440px the Japanese heading takes at most one line, and at
402px at most two; the English limits are two and three respectively.
Source links below each example use the caption role in a navigation group
named for that example. Phrase boundaries may group a heading, but no forced break fixes
an orphaned paragraph. The writer rewords paragraphs whose final line has
only one or two characters. Check Japanese in both Noto and Hiragino.

Links use an underline; meaning and availability do not depend on color.
WCAG 2.2 AA contrast is checked in both themes, including text on code
surfaces and control boundaries. Syntax uses at most four colors in
addition to text and comments. No gradients, shadows, glows or textures.

## Layout

Header, home sections and footer content share one centered container,
1120px maximum, with 24px outer gutters, 20px on phones. Every section
shares its outer edges. Inside a section, text and code have equal widths
or form explicit side-by-side columns; never a narrow paragraph stranded
to the left of full-width code. Short introductions can pair a heading
with its explanation. Unboxed lists and horizontal rules group material.

Documentation has a common 38rem maximum for prose, code and figures,
with navigation alongside. The document and both sidebars end before the
footer. On phones, navigation collapses and paired content stacks in its
reading order. The footer band itself spans the viewport at every width.

Use the spacing tokens (4, 8, 12, 16, 24, 32, 48, 64, 80px). Space above a
heading exceeds the space below it. Use proximity and alignment to express
the hierarchy, without repeated decorative labels, numbered non-sequences,
side accent bars or identical cards. Keep useful source labels and state.

## Components and interactions

Code is real text, with a filename/language title and a copy button. It
soft-wraps at token boundaries with a hanging indent; copied bytes remain
the original source. No fake terminal chrome, typing animation, trace
outlines or red result marks. An excerpt must not imply it runs by itself.
The complete example and the test remain linked beside it.

Controls use 8px radii, small informational frames 4px, code and tables 0,
and round header controls 999px. Header controls have 44px targets; all
links have at least 24px targets. Navigation, search, language and theme
selection continue to work with keyboard focus. Pages can be read without
JavaScript; navigation is not counted as a demo control.

Only state changes transition, for 150ms. No entrance, scroll or routing
animation. Reduced motion removes transitions. Tables retain readable
identifiers and may scroll within their own container where needed;
ordinary code and page content do not require horizontal scrolling. Search
result titles and excerpts wrap inside the dialog, including on mobile;
the header control's single-line label must not affect the results. The
mobile input leaves room for the cancel label in each language, including
the focus outline.

## Acceptance and evidence

Read this file, AGENTS.md “Presenting v3” and “The site”, the current
site proposal's “Site design acceptance”, and `docs/ja/glossary.md` before
editing. The shared interface-design-review procedure is applied with
these project decisions. The public work record uses repository-relative
paths, never personal paths or unrelated product names.

Render English and Japanese home pages at 1440 and 2000px in Chromium and
402px in WebKit, light and dark. Also inspect the install/docs journey,
a guide, a reference and a v2 page. The 2000px capture is the explicit
2026-12-08 acceptance request; routine checks retain their two patterns.
Inspect actual screenshots, not just measured boxes. Give a separate
reviewer the pages before the implementation rationale and record what
they understand, where current features stop and what they would do next.

Run `npm run check:ci` on the committed head, and Japanese line checks in
both Hiragino and Noto. Preserve meaningful coverage while replacing tests
for removed demos with static example, copy, no-JavaScript, link, alignment
and full-width footer checks. Paragraph orphan checks supplement the
existing heading tests. Record commands, commits, images and unresolved
issues in the draft PR. Images may be attached to that PR as requested on
2026-12-08; keep raw screenshots out of source history.

The owner's approval of the rendered screens is required before merge.
An independent review and green checks do not replace that approval.

## Reference observations

The middleware survey of 2026-12-08 is in
`docs/proposals/site-middleware-oss.md`. This rebuild also inspected
[the existing site](https://ngx.mruby.org/ja/),
[Varnish](https://varnish.org/) and [H2O](https://h2o.examp1e.net/)
in actual desktop and phone browsers on that date. Varnish gives direct
installation and documentation actions, then working configuration; H2O
links features directly to reference material. Adopt these task-to-source
relationships and stacked mobile reading order, not their visual assets,
old benchmark charts or distinct decoration.

WCAG 2.2, JLREQ and UAX #14 guide contrast, focus and Japanese wrapping.
The previous trace signature, steel/Schibsted/Geist presentation, hero
copy, ordering and unequal prose/code widths are superseded by this file.

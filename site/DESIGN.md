---
version: alpha
name: ngx.mruby.org
description: >-
  The design system of ngx.mruby.org, the site of ngx_mruby. Cool steel
  neutrals, one ruby accent, Schibsted Grotesk and the Japanese system faces
  for text, Geist Mono for code. Every example follows one value through a
  request, the Ruby that reads it and the response.
colors:
  primary: "{colors.light.accent}"
  light:
    bg-primary: "#f8f9fb"
    bg-tertiary: "#eceff4"
    text-primary: "#12161c"
    text-muted: "#4c5562"
    accent-text: "#b01336"
    accent: "#b01336"
    border-strong: "#737d8c"
    border: "#d5dce6"
    code-mark: "#fbeaef"
    decision: "#dfe4eb"
    button-bg: "#b01336"
    button-text: "#ffffff"
    code-keyword: "#175987"
    code-string: "#26653b"
    code-number: "#7d4d0b"
    code-name: "#5e3b9a"
  dark:
    bg-primary: "#0f1318"
    bg-tertiary: "#181e26"
    text-primary: "#e6ebf2"
    text-muted: "#9ca6b5"
    accent-text: "#f26d85"
    accent: "#f26d85"
    border-strong: "#6e7989"
    border: "#2a323d"
    code-mark: "#2d1c23"
    decision: "#222933"
    button-bg: "#b01336"
    button-text: "#ffffff"
    code-keyword: "#8cc6f0"
    code-string: "#8ed4a2"
    code-number: "#e8ba78"
    code-name: "#c6a8f0"
typography:
  en:
    h1:
      fontFamily: Schibsted Grotesk
      fontSize: 2rem
      fontWeight: 700
      lineHeight: 1.25
    h2:
      fontFamily: Schibsted Grotesk
      fontSize: 1.625rem
      fontWeight: 700
      lineHeight: 1.3
    h3:
      fontFamily: Schibsted Grotesk
      fontSize: 1.375rem
      fontWeight: 600
      lineHeight: 1.35
    body:
      fontFamily: Schibsted Grotesk
      fontSize: 1rem
      fontWeight: 400
      lineHeight: 1.6
    nav:
      fontFamily: Schibsted Grotesk
      fontSize: 0.9375rem
      fontWeight: 400
      lineHeight: 1.5
    caption:
      fontFamily: Schibsted Grotesk
      fontSize: 0.875rem
      fontWeight: 400
      lineHeight: 1.5
  ja:
    h1:
      fontFamily: Hiragino Sans
      fontSize: 1.625rem
      fontWeight: 700
      lineHeight: 1.4
    h2:
      fontFamily: Hiragino Sans
      fontSize: 1.375rem
      fontWeight: 700
      lineHeight: 1.4
    h3:
      fontFamily: Hiragino Sans
      fontSize: 1.125rem
      fontWeight: 600
      lineHeight: 1.4
    body:
      fontFamily: Hiragino Sans
      fontSize: 1rem
      fontWeight: 400
      lineHeight: 1.8
    nav:
      fontFamily: Hiragino Sans
      fontSize: 0.9375rem
      fontWeight: 400
      lineHeight: 1.7
    caption:
      fontFamily: Hiragino Sans
      fontSize: 0.875rem
      fontWeight: 400
      lineHeight: 1.7
  code:
    fontFamily: Geist Mono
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
  content-width-home: 1032px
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
  trace-input:
    backgroundColor: "{colors.light.bg-primary}"
    textColor: "{colors.light.text-primary}"
  trace-result:
    backgroundColor: "{colors.light.bg-primary}"
    textColor: "{colors.light.accent-text}"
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

This file is the single source of the design rules of ngx.mruby.org: the
colors, type, layout, shapes, motion and components of every page, the home
pages and the documentation alike. It follows the format of Google Labs'
[DESIGN.md](https://github.com/google-labs-code/design.md/blob/main/docs/spec.md)
(version alpha): the YAML front matter holds the tokens, and the sections
below say how to use them. The values of the front matter are those of
`src/styles/tokens.css`, which the pages use; `scripts/check-design-md.mjs`
fails when the two differ. Every rule names its source: a decision of the
owner with its date, a standard (WCAG 2.2, JLREQ, UAX #14), a design system,
a skill, or a site of the survey of 2026-12-07 ("Sources" at the end).

Read this file before changing `src/styles`, `src/components` or
`src/pages`, and before you add a color, a size, a radius or a motion.

## Overview

**Purpose.** A reader who opens any page reads it from the top down along one
obvious path, and comes away understanding ngx_mruby well enough to use it;
the design is distinctive rather than the median of other sites, and free of
patterns that come from habit rather than from a survey (owner's decision of
2026-12-07, "Decisions" in `docs/HANDOFF.md`). The agents that edit the
site judge every design choice in this order, which they derived from that
purpose for the rebrand (their procedure, not a decision of the owner):

1. Reading path. From the screen alone, a first-time reader can say where the
   page starts, what it says in order, what the software does, what works now
   and what is planned, and what to do next. The order of the content is the
   order of reading; no section competes with the one before it.
2. Understanding the software. The concrete example (a request, the Ruby code,
   the result) reads as one sequence, and code reads and copies on a 402 px
   phone without horizontal scroll.
3. Distinctive, not the median of other sites. The distinct element serves
   the reading, not decoration.
4. Technology feel from type, spacing, density and how code and data are
   shown, never from effects.
5. Constraints: WCAG 2.2 AA contrast in light and dark, Japanese line breaking,
   the terms of `docs/glossary.md` and `docs/ja/glossary.md`.

**Signature: follow one value through a request.** ngx_mruby hands one moment
of a request to Ruby. The site shows exactly that: every example is read top
to bottom as one request, and the same value is visibly carried through it,
from what the client sends, to the line of Ruby that reads it, to the status
that comes back. Two marks carry it (see "Components", value marks): the
*input mark* (a dashed box and weight 600) on the value the reader follows,
and the *result mark* (ruby and weight 600) on the result that the value
decides. Each mark has this one meaning on every page. No site of the survey threads a value through
request, code and response; this is where the site differs, and it is the
subject of the software. The direction comes from the synthesis of three
independent proposals and four rounds of rendered prototypes; the owner
confirmed prototype v4 on 2026-12-08.

**Tone.** Flat, quiet and exact: steel neutrals, one ruby accent, rules
instead of boxes, monospace only where the text is code. Light by default,
dark complete.

## Colors

One palette for every page, in light and dark (`tokens.css`). The roles:

- **Page (`bg-primary`)** and **surface (`bg-tertiary`)**: cool steel
  neutrals. Surface is the header, code blocks and the Ruby of the short
  example. In dark, surface is lighter than the page and no color is
  `#000000` (Material Design, dark theme).
- **Text (`text-primary`)**: body text, headings, and links, which are the text
  color with an underline (WCAG 1.4.1: the underline, not color, marks the
  link).
- **Muted (`text-muted`)**: captions, notes, code comments, and the dashed box
  of the input mark.
- **Ruby (`accent`, `accent-text`)**: the one accent (baseline-ui: one accent
  per screen). It is used only for the focus ring, the pressed state of a
  control, the current navigation item, the result mark, and the primary
  button (`button-bg`, with `button-text`). Not for links, headings, syntax
  keywords or decoration. Owner's decision of 2026-12-07: ruby, which ties the
  site to Ruby; the survey's alternative was a wine red.
- **Code mark (`code-mark`)**: the light ruby tint of marked code (Expressive
  Code's inline marks) and of the text selection.
- **Decision (`decision`)**: the tinted row of the line of Ruby that decides
  (the `incr` and the comparison of the quota example; the call of `route`
  in the AI gateway example). The row is a full-width tint, never a bar on
  one side.
- **Lines (`border-strong`, `border`)**: `border-strong` outlines controls and
  draws diagrams and the rule above the short example (3:1); `border` is the
  quiet separator.
- **Code colors (`code-keyword`, `code-string`, `code-number`, `code-name`)**:
  at most four besides text and muted (a rule kept from the first design of
  the site), each 4.5:1 or more on surface, code mark and decision. None of
  them is red: each keeps an OKLCH hue at least 40 degrees from the ruby of
  the result mark (names are violet), so that the result mark is told from
  the syntax by its color as well as its weight.

Contrast (WCAG 2.2; `scripts/contrast.py` computes every pair and truncates,
never rounds, as the WCAG Understanding document for 1.4.3 asks):

| Pair | Needs | Light | Dark |
|---|---|---|---|
| text on page | 4.5 (1.4.3) | 17.22 | 15.55 |
| muted on page | 4.5 | 7.16 | 7.57 |
| muted on surface (code comments) | 4.5 | 6.54 | 6.81 |
| ruby on page (result mark) | 4.5 | 6.66 | 6.48 |
| ruby on decision | 5.0 (this file) | 5.49 | 5.09 |
| button text on button | 4.5 | 7.01 | 7.01 |
| border-strong on surface (controls) | 3.0 (1.4.11) | 3.61 | 3.79 |

4.5:1 applies to text of every size, Japanese headings included: WCAG gives
no large-text threshold for CJK, and the Digital Agency design system asks for
4.5:1 at every size. The ruby on the decision row needs 5:1, above WCAG,
because a tinted row lowers the contrast that the eye reads (the v4 review
found 4.50:1 there too weak). The primary button's fill against the dark page
is 2.65:1: the label identifies the button, and SC 1.4.11 does not ask for the
boundary of a component whose text identifies it.

Status is said in words and shapes, never by color alone (WCAG 1.4.1):
"implemented", "designing" and "direction" are words; in diagrams a filled
circle is current, a ring next, a dashed ring later, with a legend.

No color is written outside `tokens.css`: component CSS uses the tokens, and
`scripts/check-css.mjs` fails on a hex value elsewhere (Expressive Code's own
stylesheet excepted).

## Typography

**Faces.** English text: Schibsted Grotesk (owner's decision of 2026-12-07,
chosen on the rendered English home page over Source Sans 3), served from
`@fontsource-variable/schibsted-grotesk`, then "Helvetica Neue" and Arial.
Japanese pages set everything, Latin included, in the Japanese faces first:
Hiragino Sans where the system has it, then the served Noto Sans JP
(owner's practice, kept since 2026-10-15). Code: Geist Mono, served by the
site (owner's decision of 2026-10-19), then the system monospace stack, then
the Japanese faces for Japanese comments. No external font URL: the build runs
offline.

**Scale.** One size per role and no others (the tokens `--text-*`): English
h1 32, h2 26, h3 22, body 16, navigation and code 15, captions 14 px;
Japanese one heading step smaller, h1 26, h2 22, h3 18. Line height: English
body 1.6, Japanese body 1.8 (JLREQ 2.4.2), headings 1.25 to 1.4, code 1.5 in
both languages (owner's decision of 2026-12-07; Digital Agency, Mono 150%).
Nothing is smaller than 14 px (Digital Agency). Weights: 700 headings, 600 for
h3, the current item and both value marks, 400 body. The same role has the
same size in a language and breakpoint; a new size needs a token and a
reason ("Layout and type hierarchy" in `docs/proposals/site.md`).

**Home heading.** `--text-home`, responsive, in `tokens.css` only: English up
to 4.5rem, Japanese up to 3.5rem, capped by the width of the heading. The
English heading takes two lines on PC, broken after "Authenticate and route",
and at most three at 402 px; the Japanese heading one line on PC and one
phrase per line (two) at 402 px (prototype v4, confirmed 2026-12-08).

**Monospace only for code.** Code blocks, inline code, identifiers (directive,
method, phase and file names), commands, the wordmark, and the numbers of data
cells. Never for headings, navigation, buttons, column headers, captions or
status words (impeccable, monospace as costume; the owner narrowed it to data
cells on 2026-12-07).

**Japanese text.** Body text wraps by character (`line-break: strict`); phrase
wrapping (`<wbr>` with `keep-all`) only in Japanese h2, diagram labels and the
home heading. A Latin name inside Japanese text is a word and breaks only at
UAX #14 opportunities (JLREQ 3.2.6; owner's decision of 2026-12-07). No
`text-wrap: pretty` or `balance` (the engines differ). A block whose last line
holds one or two characters is fixed by the writer, by a few characters more
or fewer, never by a forced break; the checks fail on it for headings, and the
writer measures paragraphs (owner's decision of 2026-11-27). Japanese is
measured with Hiragino and with Noto Sans JP (`--ja-face noto`).

**Measure.** Text blocks at most 38rem: about 38 Japanese characters (JLREQ,
"about 40") and about 75 Latin characters (USWDS 45 to 90).

## Layout

**One column, one left edge.** Every page reads down one column; groups come
from alignment, proximity and shared rules, not from boxes (Anthropic
frontend-design; impeccable). Space above a heading is at least twice the space
below it (h2 48 above, 16 below; h3 32 and 8).

**Spacing** uses only `space-1` to `space-9` (4 to 80 px, an 8 px base with 4
and 12 as half steps, Digital Agency) and the gutters: 24 px above 640 px,
20 px at 640 px and below. At 640 px and below the root size grows from 16 to
17 px so that the column keeps 21.875 em, the width at which the Japanese
pages were set.

**Widths.** The home pages are 1032 px wide; text inside them stays at the
measure. Documentation pages have a sidebar, the content column (45rem for
code, tables and diagrams; text at the measure) and an "On this page" column.

**Home page.** In reading order (owner's decisions of 2026-12-06, 2026-12-07
and 2026-12-08):

1. The heading, over the full width.
2. The hero text (the h1 and the first two paragraphs unchanged since
   2026-12-06; the third leads into the sections that follow), one primary
   button, "try it locally" (2026-12-07), the status line (v3 in development
   and its newest pre-release; stable 2.7 with its release badge), and one
   quiet line with the CI state.
3. The short traced example (`HeroTrace.astro`): the same API key sent three
   times, the two lines of Ruby that count it, the three responses 200, 200
   and 429, and a link to the full example. On PC (1040 px and wider) it
   stands in the right column, its top aligned with the first paragraph; on
   phones it follows the primary button. It is the summary; the full example
   is below it, and there is no third copy.
4. The shared dictionary, with the full example in reading order: the request, the
   Ruby handler, the three responses as a table, then nginx.conf, the test
   that checks it and its last change (the section is directly below the hero
   since 2026-12-06).
5. The AI gateway (`AgentGatewayHome.astro`): one nginx takes the Messages
   API and the Responses API, each in its own format, and charges the
   tokens of both to one client key, shown with the two requests of
   `examples/agent-proxy`. The two APIs side by side in a table, then the
   access handler, the event filter and the log handler in that order, each
   with what v3 does there, what 2.x cannot do and its code; the access
   step and the log step show their results (the routes of the two
   requests, the two log lines), which the event filter's reading of the
   usage leads to. Then the line of the sources, the limits and the
   providers' terms, the next steps, and a link to the steps of the README
   that start the example, with one sentence on how it differs from the
   smaller example of the next section. It is static: both
   APIs and the one key are seen together, which a switch between models
   would hide ("The AI gateway section of the home page", 2026-12-08, in
   `docs/proposals/site.md`). Then trying the small routing example of
   `examples/start` locally and connecting an application to it, before
   the page turns to other features.
6. What the newest pre-release gives now (its new features in full, the
   earlier ones short, one column), and its measured change (with its month,
   method and source).
7. HTTP and TCP, a few planned uses with a link to all of them (2026-12-07),
   and the documentation.

This is the order of prototype v4, which the owner confirmed on 2026-12-08;
`scripts/check-home.mjs` checks it.

**Phones.** The measured pattern is 402 by 664 px in WebKit; PC is 1440 by 900
px in Chromium (owner's decision of 2026-11-01). One column below 768 px; the
sidebar becomes a menu. No horizontal scroll of the page (WCAG 1.4.10). Code
soft-wraps: a continued line starts three characters right of where its own
text starts (owner's decision of 2026-12-07), capped at 15 characters, 5 when
the code area holds fewer than 32; the copy button copies the original text.
Tables of results become one row per item with the label above each value.
Targets are 24 by 24 px or more (WCAG 2.5.8); header buttons and menu rows 44.

## Elevation & Depth

None. The site is flat: no shadow, glow, blur, glass, noise, gradient
(background or text) or 3D object, on any page (Anthropic frontend-design;
impeccable; tasteskill 9.A; baseline-ui; owner's decision of 2026-12-07). A
surface differs from the page by its tone only: code blocks and the header sit
on `bg-tertiary`. Regions are separated by 1 px rules; the header is opaque.

## Shapes

Radii come from one set, `rounded`: 0 for code blocks, inline code, tables,
status badges and rules; 4 px for small frames (asides, the notice above a
page that is not translated yet); 8 px for controls
(buttons, inputs, the search field); 999 px for round controls (the language
link, the theme toggle). The 12 px code frame and the identical rounded cards
of the earlier design are gone: small radii or none, as the surveyed technical
sites (Oxide, Zed, Sanity) use them. Lines are 1 px, the current navigation
item has a 2 px underline, and the input mark is a 1 px dashed outline.

## Motion

Only interactive elements change: color, background color, border color,
opacity and transform, in `state-change` (150 ms, 200 ms at most; Material
Design 3 short durations). No
entrance or scroll animation, no hover lift, no `transition: all`, nothing
running after the load. Under `prefers-reduced-motion: reduce` every duration
is 0 (WCAG 2.3.3).

## Components

**Value marks.** Two marks, each with one meaning on every page:

- The *input mark* is weight 600 in the text color with a 1 px dashed
  outline in `text-muted` at offset 0; outside code the box keeps 4 px (`space-1`) of
  room from the text beside it. It marks the value that the reader follows
  (the API key `demo-free`, the model `mock-claude-large`) wherever it
  appears: in the request, in the Ruby, in a heading over the results, in a
  line of the access log.
- The *result mark* is weight 600 in `accent-text`, without a line. It marks
  the result that the followed value decides: the over-limit status (429,
  `HTTP_TOO_MANY_REQUESTS`), and the provider that the model decides and the
  credential that nginx sends to it (`provider_a`, `local-upstream-a`, the
  `provider` of the log line). The same token carries the same mark in
  every step; `Bearer` is not part of it.
- Nothing else in an example is bold: the accepted responses (200) and the
  comparison of the count are plain.

Neither mark is a link, and neither looks like one: links have a solid
underline and no outline. The first screen says what the two marks mean,
under the request line where they first appear. What the proxy sends
upstream (the upstream key) is labelled as sent upstream and stands apart
from the response that returns to the application. `src/lib/code-presentation.mjs` applies them inside code
from the block's `trace` meta, without changing the code that the copy button
copies.

**Traced example.** Request, Ruby, response, read top to bottom. Every code
block, the request and the response included, is on the code surface with a
title row that says what it is (HTTP request, the Ruby handler, nginx.conf, a
response); in the short example of the first screen the request line and the
responses stand on the page and only the Ruby is on the surface. The deciding
line of Ruby is on the `decision` tint at weight 400, with only its value
marks at 600; results as a small table
(1st 200, 2nd 200, 3rd 429) as wide as its content; the count beside each
status as the value that `incr` returns, said to be an explanation and not an
assertion of the test. Every request, Ruby line and response comes from the
test files (`loadSample`, `shared-dict-example.mjs`): the build fails when the
test changes shape, so the page cannot show what the test does not check.
The AI gateway example comes from the files of `examples/agent-proxy` and
its README, which `examples.yml` runs (`agent-gateway-example.mjs`); the
build stops when a file no longer has what the page shows.

**Code blocks** (Expressive Code): flat `bg-tertiary`, radius 0, no border, no
window frame, no line numbers. A title row holds the file name (or "HTTP
request") and the copy button; a block without a title shows the name of its
language there (Ruby, nginx, Shell), so the row is never an empty band and
the button never covers code. Lines that Expressive Code marks, and its
inline marks, use `code-mark` at weight 600; the line-marker bar on the left
edge is off (`lineMarkerAccentWidth: 0`). Examples show the real HTTP exchange
of a test, never a fictional shell prompt or OS window chrome (owner's
decision of 2026-10-29). A `$ ` prompt appears only in `console` blocks,
which are shell sessions of the documentation: the steps of the examples'
READMEs (start, agent-proxy), which `examples/check_example.py` runs by
their prompt, the curl requests of the reference pages with their output,
and the maintainer commands of the test guide. The prompt separates a command from its output. The copy button
copies such a block as written, prompt included; the trial on the home page
copies its commands without the prompt.

Code wraps only between tokens (`src/lib/code-presentation.mjs`): after `,`
`;` `(` `[` `{`, after a `/` of a path (not a leading one) and the `:` of a
header or key, before the `.` of a Ruby method call, and at spaces. It never
breaks inside a name, a namespace (`::`), a file extension or a string
literal (whose spaces are its only break points). A continued line starts
three characters right of where its own text starts. A token wider than its
line breaks inside in this order: at the token boundaries inside it (after
`,` `;` `:` `{` `(` `[` `/` `?` `&` and the `=` of `key=value`, before the `.`
of a name), then after the `::` of a namespace wider than the line, and
after a `_` or `-` only inside a name that is itself wider than the line.
This holds for every token, short or long, and for a result mark; an input
mark stays whole. A word with none of these points that is wider than the
room of its line (`Authorization` at 200% text on a phone) still breaks
between two letters.

**Links** are the text color, underlined 1 px at 0.2em. A link says where it
leads; on Japanese pages a link to an English document says 英語 and has
`hreflang="en"` (WCAG 2.4.4, 2.4.9).

**Primary button**: ruby fill, white label, 8 px radius; one per section at
most, for the action that the section leads to (on the home pages, trying
the example locally). Other actions are links.

**Header**: opaque surface, 64 px, 1 px rule below; logo and Geist Mono
wordmark, section links, search, language link (named in its own language),
theme toggle, GitHub. The current section: text color, weight 600, 2 px ruby
underline.

**Tables**: rules between rows, a strong rule under the header, numbers in
monospace with tabular figures, column headers in the text face, no outer
frame.

**Status of the project**: on the home pages one quiet line at the end of the
hero (a text link to the CI run and the badge of the test workflow); on the
2.x index pages the strip of badges; the release badge in the status line.

**Diagrams**: text in HTML, lines and symbols in SVG, `role="img"` with a
label; token colors only; the accent in at most two places; no shadow,
gradient or hover; rules above and below instead of a frame.

**Sharing card**: `scripts/render-brand.mjs` draws it from the flat C mark in
ruby, the light palette, Schibsted Grotesk and the Geist Mono wordmark.

## Do's and Don'ts

- Do start every page at one obvious place and keep one reading path.
- Do show code that runs, from the tests, and follow one value through it.
- Do use the tokens; add a token, with its contrast pairs in `contrast.py`,
  before a new color.
- Don't put a bar on one side of a box: no left or right border on a card,
  note, quote, aside, details or marked code line, Expressive Code's
  line-marker bar included (impeccable, side-tab). A rule above or below a
  block is a separator; the only vertical line is the one between the sidebar
  and the content.
- Don't use gradients, glows, glass, blur, noise, dotted or grid backgrounds,
  or 3D objects.
- Don't put an uppercase label above a heading, number things that are not a
  sequence (01, 02), or use emoji, em dashes or decorative arrows.
- Don't build grids of identical cards, nested frames, or an icon in a
  rounded square above a heading.
- Don't dress code as a terminal: no three dots, fake prompt, typing effect or
  blinking cursor.
- Don't use monospace as decoration.
- Don't use a second accent, or color alone for a state.
- Don't animate on entrance or scroll, or lift on hover.
- Don't make the page scroll sideways, or code, a status or a result table.
  A documentation table keeps each identifier of a cell on one line, and
  when its columns do not fit a phone it scrolls inside its own box; the
  result tables of the home page become one row per item instead. This
  replaces the sentence added to 4.9 of the site proposal on 2026-10-31
  (tables readable without forced sideways scrolling, a narrow
  representation for a wide comparison): one rule styles every
  documentation table, so a narrow representation would change all of
  them; WCAG 1.4.10 exempts data tables from reflow; and the CSS of `next`
  already scrolled them.

## Checks

`npm run check:ci` in `site/` runs them all; the pull request quotes its run.

- `scripts/check-design-md.mjs`: the colors, radii, spacing, type sizes,
  line heights, weights and families, and the duration of this file's front
  matter are the values of `tokens.css`.
- `scripts/contrast.py`: every role pair of "Colors" in both themes, the
  dark blocks equal, at most four code colors and each 40 degrees of hue from
  the result mark, no other block of colors.
- `scripts/check-css.mjs`: no hex outside `tokens.css`, no `transition: all`,
  no `text-wrap: pretty` or `balance` in the built CSS.
- `scripts/check-styles.mjs`: on computed styles in both patterns, light and
  dark: every color a token; sizes of the scale; radii in {0, 4, 8, 999}; no
  shadow, gradient or backdrop filter; no border on one side of a box; spacing
  from the set; durations; the home heading's lines; the right edge of
  Japanese text at 402 px.
- `scripts/check-home.mjs`: the home pages' order, the traced example from the
  test files, the AI gateway example from `examples/agent-proxy`, the
  measured change with its month and source.
- `scripts/check-japanese-lines.mjs`, with Hiragino and with `--ja-face noto`.
- `scripts/check-home-interaction.mjs`, `check-code-layout.mjs`,
  `check-focus.mjs`, `check-project-badges.mjs` and `screenshots.mjs`.

Screenshots are evidence for a review, not assets: `screenshots.mjs` writes
them to `site/build-screenshots/` (ignored by git) and `site.yml` uploads them
as an artifact; no image of a page is committed or attached to a pull request
(owner's decision of 2026-10-19, with the specimens of the first design).

## Sources

Skills read for the rebrand (2026-12-07): Anthropic frontend-design
(https://github.com/anthropics/skills, skills/frontend-design; the subject sets
the look, one place of emphasis, structure only where it means something);
impeccable (https://github.com/pbakaus/impeccable, v4.13.1; Read mode, the
antipatterns, the craft floor); tasteskill (https://github.com/Leonxlnx/taste-skill,
2.5.1; fixed colors and radii, no fake terminals, 9.A); Vercel
web-interface-guidelines (https://github.com/vercel-labs/web-interface-guidelines;
the quality floor); baseline-ui (https://github.com/ibelick/skills; one accent,
no glow as a cue); a Swiss design skill (one ink in several weights). Not
taken: one section per screen, photo-led heroes, neon and terminal costume,
glass and light orbs.

Sites of the survey (screenshots of 2026-12-07; what was taken):
developers.cloudflare.com (tables with shared rules), docs.stripe.com (action,
command and response in one sequence), linear.app (diffs for behavior
changes), resend.com (tabbed code), bun.sh (claim, number, conditions and a
way to reproduce together), oxide.computer (small radii, figures of real
state), zed.dev (light and dark both complete), tailwindcss.com (code beside
what it produces), traefik.io (entry, gate and destination in diagrams),
openresty.org (the comparison: configuration and response are not paired
there). Also seen, with what was not taken (ribbons, light bands,
illustrations, globes, pixel shapes, gradient text, top-edge color bars):
vercel.com, supabase.com, cloudflare.com, fly.io, tailscale.com, railway.com,
bunny.net, raycast.com, prisma.io, sanity.io, deno.com, astro.build,
caddyserver.com, envoyproxy.io, ghostty.org, rust-lang.org.

Standards and design systems: WCAG 2.2 (https://www.w3.org/TR/WCAG22/:
1.4.1, 1.4.3, 1.4.10, 1.4.11, 2.3.3, 2.4.4, 2.4.7, 2.4.9, 2.4.11, 2.5.8);
JLREQ (https://www.w3.org/TR/jlreq/); UAX #14
(https://www.unicode.org/reports/tr14/); Digital Agency design system
(https://design.digital.go.jp/); USWDS (https://designsystem.digital.gov/);
GOV.UK Design System (https://design-system.service.gov.uk/); Material Design 3
(https://m3.material.io/). The earlier research that the rules of type,
measure and light and dark rest on is listed in Appendices C and D of
`docs/proposals/site.md`.

The owner's decisions cited above are recorded with their dates in
"Decisions" of `docs/HANDOFF.md` and in `docs/proposals/site.md` (section 4
and section 7).

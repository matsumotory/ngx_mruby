---
version: alpha
name: ngx.mruby.org
description: >-
  An open-source nginx module specializing in the application control
  layer of AI gateways. The home page shows one painted machine with a ruby
  at its center. Its pictures go on with the scroll position and end in the
  ruby, where the reader says what to ask an agent for. A readable neutral
  palette, system sans-serif, system Japanese fonts and system monospace
  carry the documentation.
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
    link-underline: "#858891"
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
    link-underline: "#70737b"
    code-mark: "#33252b"
    decision: "#2c2f35"
    button-bg: "#a41537"
    button-text: "#ffffff"
    code-keyword: "#8cc6f0"
    code-string: "#8ed4a2"
    code-number: "#e8ba78"
    code-name: "#c6a8f0"
  # A page with data-home on its html element, in both themes
  home:
    bg-primary: "#050608"
    bg-tertiary: "#14161a"
    text-primary: "#f3f1ec"
    text-muted: "#a6a7ab"
    accent-text: "#f3f1ec"
    accent: "#f3f1ec"
    border-strong: "#858991"
    border: "#373a40"
    link-underline: "#70737b"
    code-mark: "#a01228"
    decision: "#2c2f35"
    button-bg: "#f3f1ec"
    button-text: "#0b0b0d"
    sheet: "#151517"
typography:
  # The large words of a page with data-home on its html element, in a wide
  # window. src/home-page/home.css has the other windows, and gives the
  # English page, whose lines are longer, min(2.6vw, 4.6svh) for "heading" and
  # min(1.95vw, 3.2svh) for "say".
  home:
    title:
      fontSize: min(3.75vw, 6.5svh)
      fontWeight: 700
    heading:
      fontSize: min(2.9vw, 5.1svh)
      fontWeight: 700
    say:
      fontSize: min(2.4vw, 3.3svh)
      fontWeight: 700
  en:
    h1:
      fontFamily: system-ui
      fontSize: 1.875rem
      fontWeight: 700
      lineHeight: 1.5
    h2:
      fontFamily: system-ui
      fontSize: 1.375rem
      fontWeight: 700
      lineHeight: 1.6
    h3:
      fontFamily: system-ui
      fontSize: 1.1875rem
      fontWeight: 700
      lineHeight: 1.6
    body:
      fontFamily: system-ui
      fontSize: 1.0625rem
      fontWeight: 400
      lineHeight: 2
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
      fontFamily: Hiragino Kaku Gothic ProN
      fontSize: 1.875rem
      fontWeight: 700
      lineHeight: 1.5
    h2:
      fontFamily: Hiragino Kaku Gothic ProN
      fontSize: 1.375rem
      fontWeight: 700
      lineHeight: 1.6
    h3:
      fontFamily: Hiragino Kaku Gothic ProN
      fontSize: 1.1875rem
      fontWeight: 700
      lineHeight: 1.6
    body:
      fontFamily: Hiragino Kaku Gothic ProN
      fontSize: 1.0625rem
      fontWeight: 400
      lineHeight: 2
    nav:
      fontFamily: Hiragino Kaku Gothic ProN
      fontSize: 0.9375rem
      fontWeight: 400
      lineHeight: 1.7
    caption:
      fontFamily: Hiragino Kaku Gothic ProN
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
  space-section: 96px
  space-subsection: 36px
  gutter: 24px
  gutter-narrow: 20px
  measure: 42.5rem
  content-width-home: 1120px
  header-height: 64px
motion:
  state-change:
    duration: 150ms
    delay: 0ms
    timingFunction: ease
  lights:
    duration: 2200ms
    repeat: 1
  paint:
    duration: 1100ms
    repeat: 1
  card:
    duration: 360ms
    repeat: 1
  play:
    duration: 40000ms
    repeat: 1
  answer:
    duration: 1529ms
    repeat: 1
components:
  page:
    backgroundColor: "{colors.light.bg-primary}"
    textColor: "{colors.light.text-primary}"
  header:
    backgroundColor: "{colors.light.bg-primary}"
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
    backgroundColor: "{colors.light.bg-primary}"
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

The home page shows that direction. The model API proxy is the first
implemented configuration toward it, not the whole definition of the
project. Readers operating AI applications should understand what the
software does from the page, and hand installation, configuration and
migration to their agent or find them in the documentation. Existing nginx
uses and stable v2 documentation stay accessible.

Sources of this direction are `docs/proposals/v3-plan.md` (purpose, agent
proxy and verification), `docs/proposals/edge-control.md` (purpose and
use-case ledger), item 18 of section 7 of the plan (the direction of v3,
decided on 2026-12-08), and the public
[beta.1 design and implementation report](https://research.sakura.ad.jp/blog/ngx-mruby-v3-beta1-report).
The historical usage survey in `docs/proposals/archive/site-middleware-oss.md`
informs compatibility and supporting documentation; it does not replace
the adopted v3 direction with the priorities of past deployments.

### Home page direction adopted on 2026-12-24

The home page shows what ngx_mruby does, and the documentation is read by
agents. A person looks at the pictures and sees that requests of AI
applications and agents pass a decision in Ruby inside nginx, on their way
to model APIs and MCP servers. What they do next is to ask their agent.
Explanations, limits and procedures stay in the documentation, which the
agent reads in full.

Words are the last means of the home page. When a picture is not
understood, the picture is redrawn; a sentence, a second explanation or a
label is not added to it. In doubt, words are removed. This replaces the
direction of 2026-12-08, whose home page described the current capabilities
in sentences and listed the documentation. An inventory found that seven
tenths of its characters were not needed to tell what the software is or
what to do next, that drawings took 0.14% of the page, and that the page
kept growing, because every new guide had to be linked from it.

### The machine, adopted on 2026-12-26

The home page is there to be looked at. It shows ngx_mruby as one machine
that a person likes to look at and wants to come closer to: an engine,
painted all over like a scale model, in a dark studio, with one ruby at its
center. What it does is seen on it. What has to be read is handed to the
reader's agent.

This replaces the line drawings of 2026-12-24. They were understood, but
nobody had a reason to look at them twice, and they could have stood on the
page of another gateway. What stays from that direction: words are the last
means, a picture that is not understood is made again instead of explained,
and the page lists no documents.

### Everything is asked of an agent, adopted on 2026-12-27

Text is read by agents, so the home page gives a person nothing to read and
no document to open. Its one verb is to ask: whatever can be pressed for
what a person wants to do gives a text to hand to an agent. Trying it with
Docker, installing it, the three uses that the scenes show, a rule of one's
own, an upgrade and the search for a fault are all asked in the same way. A
person who wants to read finds the documentation in the header and at the foot
of the page. The link to the other language stays in the header at every
width: a reader looks for it before anything else can be read.

### One machine that moves with the scroll position, adopted on 2026-12-27

From the first screen to the last one the page is one work: one machine, one
light and one camera that goes around the machine and comes to its ruby. It is
a page that one scrolls, not a video: the pictures go on with the scroll
position, forwards and back, as fast as the reader likes. A button lets the
page go on by itself, through all of it in 40 seconds. Every moment has the
quality of the first photograph, so all pictures are rendered from one model,
and none is drawn while the page is read.

The scenes show that a line of Ruby can be changed, and what follows from it:
the same request goes elsewhere, the limit stops the next request, the same
call passes with another key. Each is a movement of its own, to branch off, to
pile up and to open. This replaces the three acts of 2026-12-26, whose scenes
showed one request that passes and one that does not, in three places that
looked alike, and whose tubes, plates and frames around words competed with
the machine.

### What a reader wants, the answer, and one button, adopted on 2026-12-28

The page is for a person who does not know the software yet and has one of the
problems that it solves: the model API has to be another one, a key uses too
many tokens, an agent must not call a tool. A scene therefore begins with what
the reader wants, the machine shows what happens, and the answer comes when it
has happened. Only then a button comes, the only white one in the view, and it
does the one thing that follows: it opens what the reader's agent is asked
about exactly this.

This replaces what stood there on 2026-12-27: the second line of a heading was
there in gray from the beginning, and said the answer before it was to be seen.
The pictures are the same.

### Something to talk over with an agent, adopted on 2026-12-29

A reader does not come to run a container. They have a system, and want to know
what the software could do for it. An ask therefore starts a conversation: the
agent asks how the system is, compares ways to do it, with what speaks for each
and what against it, shows the configuration and the Ruby of the one that the
reader has chosen, and changes nothing before the reader agrees.

At the end of the page six topics stand below each other, and the reader chooses
one. The button of the header opens the same list from everywhere, with some more.

This replaces two things of 2026-12-28. The page led to a trial in Docker, from its
first button to its last one. And what else one could ask for stood behind a small
link at the lower left, where nobody found it. The trial is one of the six topics
now, and it ends with the reader's own system.

<a id="homepage-direction-adopted-on-2026-12-08"></a>

The direction of the project does not change: the home page leads with the
[v3 direction](../docs/proposals/v3-plan.md#1-purpose), an nginx-based
gateway for AI applications that combine models, agents and MCP
components, with Ruby as the policy mechanism and nginx as the transport.
The site stays the site of a middleware OSS: the name says what the
software is, and nothing on the page is a demonstration to operate. The paint
that a reader can choose changes the picture only, and nobody needs it to
understand the page.

## The home page

<a id="reading-order"></a>

One machine, whose pictures go on with the scroll position. From the top:

1. The engine in its studio. The first screen has three lines that everything stands on:
   the left edge, the end of the title, and the red light that falls from the engine. That
   light is what leads down. It goes on behind the title to the lower edge of the window,
   and a brighter one runs down in it, again and again, out of the lens below the ruby. On
   a phone it is the line between two columns. On its left is the button 40秒で見る, 40-sec
   tour, which lets the page go on by itself. On its right are the three paints and,
   below them, one quiet word: スクロール, Scroll. The light beside it says the rest. In a
   wide window the title and the button stand beside the engine, and the quiet word at the
   light, near the lower edge.
2. Where the requests of AI agents go in.
3. Three uses. The model gets another destination, a key that has used too many
   tokens is refused, and an MCP tool that a client may not call is refused, but
   passes with the key of a client that may. The first line says what the reader
   wants, the second one the answer, when it has happened, and below it comes the
   button that takes it to the reader's agent.
4. The name of the software, and what the three uses have in common: all of it is
   decided in Ruby.
5. The ruby, which fills the window. In it, or below it in a narrow window, stand
   the topics that a reader can talk over with an agent, under one heading
   ([The asks of the home page](#the-asks-of-the-home-page)). At the foot is the
   license, which leads to the source.
6. The footer: the newest pre-release and the newest stable release from the
   git tags, the links to the documentation and the project, the author and the
   license. Until v3.0.0, the stable number leads to the v2 documentation.

The header stays in the window: the logo, the documentation, the other
language, and a button that opens the list of all topics. Two round buttons at the lower
right let the page go on by itself and lead back to the start. The ring around the first
one says how far one is, for who scrolls, too. They come while the button of the first
screen goes, so that there is one at every moment.

The links to documents, releases
and the state of CI are on the [documentation index](../docs/README.md) and
in `llms.txt`, not here: a pull request that adds a guide links it there
(`check-home.mjs` compares the index with the pages).

There is no performance figure, benchmark, list of documents, badge,
terminal or screen of a tool. The page has one palette, the dark studio, in
both themes of the site, and does not change the theme that a reader has
chosen for the documentation.

### The world of the home page

- **Only the machine is elaborate.** All of the work goes into its pictures:
  the paint, the metal, the glass, the light. What a reader presses is plain.
  The one white button of a view is what the page offers at that moment: to let
  it go on by itself on the first screen, to take it to an agent below an answer.
  At the end there is none, because the reader chooses there: the topics are lines
  of the same weight. What is always there has a thin line only: the button of the
  header and the two round ones. A word has no frame, plate, shadow or color of
  its own.
  A control that looks like a part of the machine is a mistake, and so is a
  second white button in the same view.
- **There is one ruby**, and it is where everything is decided. Nothing else on
  the page is a red stone, a red button or a red line to decorate it. When it
  decides or answers, it lights.
- **A color of light means one thing.** White light passes: a request, or an
  answer on its way. Gold is what has been used: the tokens. Red is where a rule
  stops: a refusal, and the limit, which is red in the line of Ruby, too. Other
  letters of that line that have just been changed are white, and brighter than
  the rest.
- **Words are few, and part of the composition.** They are white, stand in the
  dark that the picture leaves for them, and have the size that their place
  asks for. The answer of a scene comes when what it says has happened, and the
  dark is empty until then.
- **One moment shows one thing.** No picture needs a legend, an arrow or a
  number beside it. A name stands on the part that it names.

The machine has no mark, name or shape of a real maker, vehicle or character,
and no logo. Its three paints are a dark metallic blue with gold, gunmetal with
copper, and candy red with blue.

### The words of the home page

`site/src/home-page/text.mjs` holds every word. The limits count the
characters that a reader sees, without spaces and without the version numbers,
which come from the git tags:

| | Japanese | English |
|---|---|---|
| First screen, computer / phone | 70 / 65 | 95 / 90 |
| Page, computer / phone | 380 / 375 | 580 / 575 |
| Title / the two lines of another part | 24 / 22 | 40 / 40 |
| Sentences besides the asks | 0 | 0 |
| Topic / first line / rule / text of an ask | 13 / 32 / 28 / 200 | 24 / 60 / 60 / 360 |
| Links, header and footer included | 16 | 16 |

`check-home.mjs` fails above a limit. A change that needs more room takes
other words away; it does not raise a limit. Three were raised once, on
2026-12-28: that of the page, from 255 to 370 characters in Japanese and from 375
to 580 in English, that of the two lines of a part, from 14 to 22 and from 24 to
40, and that of the links, from 15 to 16. A scene did not say which problem of
the reader it is about, and had no button, and nothing on the page led to the
source where it says what one tries. Those of the first screen were raised on
2026-12-29, by 5 in Japanese and by 10 in English, and that of the page by 10 in
Japanese, for the words that say that one can scroll: with the button alone, one
could take the page for a video. Those of an ask, which stands on its card only, were
raised on 2026-12-29: an ask that talks something over says what the
agent asks first and what it compares. The rules behind the numbers:

- A word that a picture or another word says already goes. Few words, and each of them
  well chosen: one that sounds translated, abbreviated or like a specification is
  worse than none. So a new or changed word is read by a native reader of its
  language, or by two models that write that language well, before it is published.
- The same action has the same words everywhere, and the usual ones of its language:
  エージェントと相談 is Ask your agent, on the header as in a scene.
- One thing is said once. A heading has no text under it.
- The first line is what the reader has or does, and the second one is what
  happens. The light that comes in has a name only. Both are plain statements: no question mark, no full stop, no figure of
  speech, no word that only a reader of the documentation knows.
- What can be pressed says in full what happens: a button names the agent each
  time, and the topics stand under a heading that does. これを頼む says neither who
  is asked nor how.
- An agent or an app of another maker is named only on the card, where a button
  opens it, and not in a heading.
- The line of Ruby on the machine is the rule itself, not an example of it. It
  stands word for word in `test/html/home_gateway.rb`, which a test runs, in
  `RUBY` of `text.mjs`, from which a screen reader gets it, and in the program
  that makes the pictures (`check-home.mjs` compares the three). What runs in
  Docker, `examples/gateway/gateway.rb`, has the same rules (`check-home.mjs`).
- A name stands on the thing it names, as a plate or an engraving. No
  legend, caption or number stands beside a picture.
- What is shown is true of the newest pre-release. A planned use, or a
  capability that is only on `next`, is not shown.
- The description of each part for screen readers, and the description for
  search, say the same as the pictures, and do not count.

The words are set without the space that the documentation gets between
Latin and Japanese letters, because they were placed with the pictures. The
faces of the page hold only the characters that it writes
(`src/home-page/fonts/chars.txt`); a new character needs the faces to be cut
again with `make.sh` there.

### The asks of the home page

`site/src/home-page/asks.mjs` holds the asks, the texts that a reader hands to
an agent.

- **Which asks.** What the reader's own system could do with the software, which
  is the first one; each of the three uses; the installation into the reader's
  nginx; a trial in Docker; a rule of one's own; a newer version; and the search
  for a fault. The first six stand at the end of the page, and the list of the
  header has all of them, with the words of the reader as the last line. A use on
  the page without its ask is not finished.
- **What an ask says.** The first line is what the reader wants to talk over, as
  one would say it to a person, and the second one names the page to read. Three
  to five rules follow, in the order of a conversation: ask me first how it is
  here, compare ways to do it, with what speaks for each and what against it, show
  me the configuration and the Ruby of the one I choose, do not print keys or
  tokens, run and change nothing before I agree. The page that it names has what the
  agent needs for that. The trial names the page of `examples/gateway/`, whose
  commands and outputs are checked.
- **One place for a text: its card.** Every topic opens its card, and the button of
  a scene that of what has been seen. The button of the header opens a card with
  the list.
- **The card** shows the text in full, for whoever wants to see or change it: a
  changed text is the one that is copied and handed on, for as long as the page is
  open. Below it is one row, from the left edge of the text to its right one: the
  button that copies it, and a round one like those of the stage. On a touch device that can share a text, that one
  opens the sheet for it. Elsewhere it puts two apps
  into the place of the first button, with the text in their input box, as in the row
  of [Handing a page to an agent](#handing-a-page-to-an-agent), and turns into the cross
  that brings it back. Nothing else moves, and no line of links stands below the button:
  a way that few need shows as a sign until somebody asks for it. The card covers the page, so it is a step of the browser: its
  cross, the Escape key, a press beside it and the step back close it, and the
  reader is where they were, with the focus on what they had pressed. A card that
  is opened from the list takes its place. While one is open, the page does not go
  on by itself, and afterwards it does.
- **After the press** the button says that the text is copied (コピーしました).
  When the card is closed at the end of the page, the topics go into the ruby,
  which lights and is as before after 1.5 seconds.
- **A refused clipboard** leaves the text selected on the card, and a screen
  reader is told so.
- **Without scripts** the list at the end has all asks, and each opens its card.
  A browser without popovers shows the cards at the end of the page. The
  buttons that need a script are gone. It is the same when the script of the
  page does not come.

Nothing is sent from the page.

### The pictures of the home page

What a part of the machine means is the same in every scene:

| Part | Meaning |
|---|---|
| Engine | nginx, which every request passes |
| Ruby at its center, in the ring with the engraving RUBY INSIDE NGINX | Ruby, which decides about each request |
| Bar with a line of Ruby | the rule that decides, word for word |
| White light | a request, or an answer, on its way |
| Outlets with the plates `api_a` and `api_b` | model APIs |
| Gold rings that pile up | the tokens that the answers have used |
| Red ring around them | the limit |
| Valve at the intake | the refusal of the next request |
| Disc with seven openings | the tools of an MCP server. The lines of Ruby name `search`, `fetch` and `write`. They do not name `list`, `archive`, `purge` and `export`, which stay shut. |
| Plug with the name `reader` or `writer` | the client, by its key |

Each scene shows what a test does with one Ruby file, `test/html/home_gateway.rb`
(`test/t/cases/home_gateway.rb`, `test/conf/conf.d/165-home-gateway.conf`):

| Scene | What happens | In the test |
|---|---|---|
| `route` | A request for `model-a` goes to `api_a`. The line is changed to `api_b`, and the next request, which is the same, goes to `api_b`. | A changed line sends the next request to the other API, without a reload. |
| `budget` | The limit is set to 200. Four answers pile up their tokens, 210 in all, and the next request is thrown back. | After answers with 50, 45, 55 and 60 tokens, the next request of the key gets 429 and reaches no API. |
| `tools` | With the key of `reader`, `search` and `fetch` are open, and a call of `write` is refused. | The calls of `search` and `fetch` reach the server, and that of `write` does not. |
| `key` | With the key of `writer`, `write` opens, too, and the same call passes. | The call of `write` with the key of `writer` reaches the server. |

A change of one of these lines or of what they do changes the pictures, and a
new scene gets its row before it is made.

**All pictures come from one model** (`site/art/`, whose `README.md` says how to
make them). The photographs of the first screen and the before and after of
each scene are in `src/home-page/stills/`, and the pictures of the way in
`src/home-page/film/`. `stills/source.json` names the engine that the
photographs show, and `check-home.mjs` fails when the model has become another
one: they are then made again. The first picture of the way takes the place of
the photograph without a jump, at most one pixel apart. It lies below the
photograph, which covers it until it has gone to its place in it, so that nobody
sees two engines (`check-home-film.mjs`).

**The parts below each other say everything.** Where the pictures cannot go on
with the scroll position, the page shows the engine, the scenes, each with one
picture before its answer or none and one after it (`panels.mjs`), and the ruby,
below each other, with the same words and asks. A first reader who sees them with
the words covered must be able to say what goes where, who decides and what came
back.

**The rules of the other pages have an exception here, for the pictures
only.** An element with `data-paint` is part of a picture: it holds no word
and no control and is hidden from screen readers, and only there gradients,
masks and blending are allowed, and a light that passes after the load. One more
rule is allowed by its name: the large letters have a mask, with which a light
shows them (`check-css.mjs`, `check-styles.mjs`,
`check-home.mjs`).

### The way through the home page

The way around the engine is a row of pictures, 592 for a wide window and 696 for a
tall one, and the machine itself. The browser has its shape, with few triangles and
without paint, and knows where each part is on the whole way. For each frame of
the screen it draws the machine as it stands at that moment, and takes the color
of every point from the picture before and from the one after
(`src/home-page/film/`; the code calls this way the film). Its time goes from 0 to
120, `film/plan.js` says which time belongs to a scroll position, and when the
words are there, and `film/pace.js` which time belongs to a second of the way that
goes on by itself.

- **The scroll position is the time.** The film follows it softly in both
  directions, one position always gives the same picture, and the page never
  holds the reader back. It rests where the reader rests, and every moment is as
  sharp as a photograph. Nobody rests where one place dissolves into the next (15.6
  to 17.9): the film goes on to the place before it or after it.
- **What is near passes what is far.** A picture that moves as one plane lets the
  parts jump against each other with every new picture, and that is what one sees
  as dropped frames, however many there are. So the browser moves the parts and not
  the pictures (`film/machine.js`, `film/screen.js`). What another part hides in one
  of the two pictures comes from the other one. That is so at 60 frames a second and
  at 120, slowly and fast, on the way down and up. What one sees through the glass tube
  of the arm lies on the far half of the glass, which is a part of the machine for that:
  taken from where it is, far behind the machine, it fell apart between the ribs.
- **Nothing starts or stops at once.** Where the page goes on by itself, the camera
  takes its time from rest to its full speed, and to come to rest. The measure is how
  far the points of the machine's shape go in a window that is 810px high: 300 of them,
  in each of the two forms, and of those in the window the 80th percentile. Within a
  quarter of a second, that changes by at most 3.5px a frame, but for the flight into the
  ruby, where one sees nothing but light. It was up to 9px, which looked like a jerk. For
  the same reason the camera goes no faster than 6.5px a frame: a short run with fast ways
  between long stops looks as if frames were missing. The words of a scene stand still, so
  one reads them while the camera goes on. The step `pace` of `art/film/make.mjs` works
  that out from the timetable and the machine, and `npm test` fails when `film/pace.js` has
  another way or changes faster.
  Out of the light of the ruby, the next place comes with 8px a frame and is as slow as
  the rest a quarter of a second later.
- **What goes fast has the blur of a film.** Where a point of the picture goes farther
  than about 3px in a frame, it has the colors of the way that it goes in 0.4 of that
  frame. The ribs of the machine stand 5px apart, and seemed to jump. A picture that
  rests has none of it, and neither has the wall: nothing jumps there, and each edge of
  the machine left a line on it, beside itself. For the same reason, the wall takes its
  color rather from the picture in which no part stands right before it, where only one
  of the two is so. A part near the camera is out of focus, and covers more of the wall
  than its edge does.
- **Little is out of focus.** The camera has a third of the blur that it had,
  but where the picture is that of a photograph. One can read what stands on the plates,
  and a part has an edge along which the browser can take it out of the picture. With
  the blur, more light paths and more bytes changed nearly nothing.
- **A light that flies is drawn, and not a picture.** A request crosses the window in
  a sixth of a second, and there would be four pictures of it. The pictures are made
  without these lights. The browser adds each as light, with its glow, with what it
  lights up and with its image in the floor, before the curve that makes a picture from
  light (`tone` in `art/lib/grade.py`), so that it looks like the one that Blender would
  have made. What stands before a light hides it, and its glow with it. Right before the
  camera a light comes out of the dark, with a soft edge: there, one was wider than the
  window for five frames, which looked like a flash.
- **Whatever flies is gone before the time goes slower.** The run nearly stops where one
  reads. What a closed intake threw back was in the air then, for four seconds at a
  fiftieth of its speed, and looked like pictures that come late. Now it bursts at its own
  speed, in half a second, and the time goes slower when nothing flies any more. The
  picture itself goes on a little towards the reader meanwhile (`nearerAt` in
  `film/plan.js`), so that it does not look stopped. `test-home-page.mjs` fails when a
  light is there while the run is slower than a quarter of its mean speed.
- **The floor is a mirror.** What one sees in it moves as the machine behind it would, and
  not as the floor, or it would be there twice between two pictures.
- **It looks like a picture of that moment.** `node site/art/film/make.mjs compare` lays
  what the page draws beside pictures of moments of which it has none. Look at them after
  a change of `film/screen.js`, `film/machine.js` or the lights.
- **Nothing is asked of the graphics processor.** A picture that it has got stays open
  for some frames, and is not closed when it says that it has read it. For the answer,
  Safari waits until it has done all that it was told before, up to 9 ms on an iPhone 17
  Pro. How many frames are late does not depend on it: 0 to 3 of 1190 with the question,
  and 0 to 8 without it.
- **A late picture does not hold the film up.** Where the reader is faster than the
  line or the device, the machine goes on all the same, with the colors of the nearest
  picture that is there.
- **All pixels, and as many all the way.** An iPhone 17 Pro that got fewer when it was
  late, and more again when it was in time, changed them four times in a run and was late
  with 4 to 5 % of its frames all the same. So a device keeps all pixels, also when it is
  late in a scene, and what it draws there is made lighter. Only one that is late with half
  of its frames in three windows of 30 frames in a row gets fewer: at once as many as it can
  draw, by the time that a frame has taken, and no more of them on the way. A phone goes
  down to half of them along each side, and a computer or a tablet to 0.7, because one
  sees its pixels. Who rests sees all of them, and there the device tries once more to go on
  with them: it may have been busy with something else. When fewer do not help, something
  else holds the device up, such as a phone that saves its battery, and all pixels come
  back for good (`film/ease.js`).
- **A frame costs a phone little.** An iPhone was late with half of its frames
  (1165 of 2354). What is around a place of a picture is looked up when the picture comes,
  and not for every point of the window. The machine is drawn once for a frame, also
  where lights fly. The edges are not smoothed on a screen with 2.5 pixels or more for
  one of CSS, where nobody sees a step. Together that is a third of the time less.
- **No scene costs much more than the others.** An iPhone 17 Pro was late with none of its
  frames for 19 seconds, and then until the end of the run: with 83 of 2283, 151 of 2149
  and, with fewer pixels from the start, 32 of 2338. In
  that second the token limit bursts, with eight lights at once. Their glow is made in a
  sixteenth of the points now, and what the weak ones light up comes from the places of the
  strong ones near them. The machine is not worked out in the dark beyond the edge of a picture:
  that is up to a quarter of a narrow window, and took up to half of the time for a frame.
  The heavy scenes take 21 to 43 % less time with the same picture (`film/screen.js`). After
  that, the iPhone was late with none of 2393 frames in a first run, and in a second and a
  third one right after it with 108 and 89, from the 18th second on. With one new picture
  after the other (`film/reel.js`), these were 41 and 29, in the seconds 19 to 25 and 30 to
  32. Compare
  the time of each scene on a graphics processor before and after a change there.
- **Words stand on the picture of their own part.** A reader who flicks through
  several scenes is further ahead than that. A small picture of each part, all in
  one file that comes after the first picture of the way, takes the place of one
  that belongs to other words (`SIGNS` in `film/plan.js`). From then on, none of
  another part comes back until the pictures of the way are there again.
- **A run keeps the screen on.** It takes 40 seconds, and a phone may go dark after 30
  without a finger (`film/player.js`).
- **Nobody passes by an answer, and nothing hangs.** Where something has happened,
  the way is slower, for who scrolls and for who lets the page go on by itself. An
  answer stays for at least a third of a window of scrolling and 1.35 seconds, and the
  button below it for 0.4 to 0.55 of a window and 1 to 1.4 seconds
  (`test-home-page.mjs`). Two lines are read in a second, and whoever scrolls while
  nothing moves thinks that the page hangs. So something always goes on: a light is
  on its way, and the page itself moves towards the pictures by up to 4.5 % while
  their camera hardly does (`NEARER` in `film/plan.js`). Where a window has no room
  for that, a scene is so much smaller at first.
- **One thing changes at a time.** Where a line of Ruby changes, the reader reads
  it as it was for a second, its letter turns, the new line is there alone for half
  a second, and only then the heading goes on. It has 0.6 seconds before the camera
  moves away, and is read further then. A letter that turns while a line of words
  comes is not seen, and neither are the words. While the reader reads the machine,
  the first line of the heading steps back to 0.6 of its light, or it would be the
  brightest thing in the window. It keeps its contrast (`test-home-page.mjs`,
  `check-home-film.mjs`).
- **The play button** lets the page scroll by itself, through the whole way in
  40 seconds. It once took a minute, and a reader waited at two lines that are read in a
  second. Whoever wants to look longer stops it. A wheel, a finger, a key, a press anywhere, the same button or a
  hidden tab stop it, and the reader goes on from exactly there, by hand or with
  the button (WCAG 2.2, 2.2.2). Nothing starts it but this button. Its ring shows
  how far one has come.
- **A clock** moves four things besides, once each and never for more than
  2.5 seconds: the light that passes over the photograph when it has come, with
  the glow of the ruby (2.2 seconds), the light that brings another paint (1.1
  seconds), the ruby that answers (1.5 seconds), and a card (0.4 seconds at
  most). Nothing flashes more than once a second.
- **What comes over the line** moves the light of the first screen while it waits for the
  pictures of the way ("The weight of the home page"). It follows softly, and never goes
  back. The last glow of the ruby takes 0.9 seconds.
- **One light goes on** on the first screen after that: the one that runs down to the lower
  edge of the window and says where the page goes on. It needs 2.2 seconds, and
  comes again 0.6 seconds later, until the first press, key or turn of a wheel:
  then it runs to the edge once more and does not come back (WCAG 2.2, 2.2.2).
- **Nothing else runs at rest.** While nothing changes, nothing is drawn and no
  frame is asked for. The light on the first screen is a layer that the browser
  moves by itself.
- **A window that changes** keeps its moment: another size, a phone that is
  turned, and the change to the parts below each other show the same scene.
  Nothing follows the bars of a browser that come and go while the reader
  scrolls: the page stays under the finger.

The page shows its parts below each other without JavaScript, in print, with
reduced motion, for a reader who saves data, in a window lower than 35rem, and
without WebCodecs, WebGL 2 or a graphics processor. It changes to them, at the
same scene, when the server does not have the pictures, when they cannot be
taken apart, and when the graphics processor goes. Then it no longer goes on by
itself, because the button that would stop it is not there. The console says the
reason.
When only the connection is lost, the last picture stays, the words and the asks
go on, and the pictures come when it is back.

Every word has a contrast of 4.5:1 with what is behind it (WCAG 2.2, 1.4.3), all
the way and in both languages (`check-home-film.mjs`).

### The weight of the home page

[How to find out what a frame costs](art/README.md#how-to-find-out-what-a-frame-costs)
has the order of measurement, the commands and the comparison of pictures.

**As fine as the screen.** The pictures are what one comes for, so all pixels of
the screen are drawn, on a computer, a tablet and a phone. The weight is not kept
low for its own sake: 45 MB at most, which take less than 4 seconds at 100 Mbit/s.
The first screen weighs little and comes first, and the reader looks at it while
all the rest comes.

In bytes as they are sent, for one reader (`check-home.mjs` fails above a
limit):

| Part | At most |
|---|---|
| Everything until the first screen is there: HTML, styles, scripts, faces and the photograph | 360 kB, and 600 kB where the window takes the largest photograph: a laptop with two pixels for one of CSS, a screen of 3840 by 2160 or a tablet |
| All scripts for one window, with the names of the files with its pictures | 36 kB |
| One file with pictures of the way, small / full / fine | 90 kB / 260 kB / 900 kB |
| All pictures of the way, small / full / fine | 5.5 MB / 15 MB / 42 MB |
| The shape of the machine, and where its parts are | 1.2 MB |
| The small pictures that stand for the parts of the way, all in one file | 160 kB |
| One photograph, by its form and width | 50 kB (960px) to 402 kB (4608px) |
| All photographs in the repository | 10 MB |

**The first screen is there at once.** The first paint has the title, the button
and a small blurred photograph from the HTML. The sharp one takes its place as
soon as it has come, and only then a light passes over it. No word and no picture
waits for a movement, and what moves there changes its opacity and its place
only, which costs a phone the least. The words of the later parts are hidden until
the film gives them their moment.

**No file waits for another one.** A server that has not sent a file for some time
takes about 0.3 seconds for each, and a browser learns of a file only from the one
before it. So the HTML has the styles of the page, and the first paint needs
nothing else. The photograph, the scripts of the way and the list of its pictures
are asked for at once, as soon as the browser has read the frame of the
photograph (`lights.js`, `scripts/settle-home.mjs`).

**What a device does with the page** can be read on it: with `#gauge` at the end of
the address, a corner of the window has the browser, the pixels of the screen and
those that are drawn, how evenly the frames come, and of those that move how many
came late, had to do without their picture or had a fine one. It says how long the
page takes for a frame, and the graphics processor, which scenes have the fewest frames
a second (at a time of the film), how long the device takes for the pictures of a file, how much has been
loaded, and when the first screen was there (`gauge.js`). What has been loaded is what
the pictures of the way weigh, from the line or from the cache, and what everything
else has taken from the line. `CONTRIBUTING.md` asks for a
screenshot of it with the report of a problem. It sends nothing, and nobody else
loads it.

**What holds the frames up on a device** says `#measure` (`measure.js`). All files
come first, so that the line has no part in it. After one touch, which lets the page
keep the screen on, it goes on by itself from its start to its end, three times in about
two minutes, because no two runs are the same. The table has the late frames of each
second, how often the number of pixels changed, and what the longest frames were for. To
find the reason of late frames, look at what is drawn from the first late second on, or
add runs that leave one thing out each, in turns with the others: where the late frames
go, that was it. Look at it before anything is made lighter: a guess at the reason has
been wrong more than once.

**The photograph comes first.** No picture of the way is asked for until it is
there or the reader does something.

**All pictures come before the way opens.** The slightest hitch on the way is what
one remembers of it. So nothing is loaded while the page moves, and what holds a
frame up there is the device and not the line. The first screen waits for the
pictures (`data-loading`, `head.js` and `page.js`), and what is on it anyway says how
many are there: the ruby gets brighter, its light grows out of the lens down to the
lower edge of the window, and a light goes round the button, which has the share as a
number and no word. When all are there, the button turns white, the words that one can scroll
appear, and the light begins to run. The title, the paints, the header and the asks
work from the start, and whoever presses the button meanwhile gets the run when it
can begin.
When all are there, the page gets twelve windows long at once. The title asks for a layer of its
own from the start, so that it need not be drawn anew then, and the button gets
white in a fifth of a second and not in one frame (`home.css`). The place of the
scrollbar is there from the first paint on and stays (`overflow-y: scroll`). On most
computers a scrollbar takes its place from the page, and browsers leave it out of
`100vw` for as long as that stands there: when it went with the wait, the title, whose
size comes from `100vw`, grew by half a pixel and moved. `check-home-film.mjs` looks at
the first screen with such a scrollbar, which a browser without a window hides
otherwise.

- The files come eight at a time, in the size of the window when all of them take 8
  seconds at most, as far as one can tell from those that have come, and otherwise in
  a smaller one (`bringAll()` in `film/reel.js`).
- What the graphics processor needs once only is done meanwhile, too: the memory for the
  pictures that are there at the same time, and its programs (`furnish()` in
  `film/reel.js`, `warm()` in `film/screen.js`).
- Nobody waits for more than 15 seconds. Then the way opens with what is there, and
  the rest and the larger ones come on it, as described below.
- Whoever comes back to a place further down, or by a link to the asks, goes on from
  there at once. For them the pictures come on the way as well: the first three files
  first, and on a fast line the small ones of the next twelve, because the first
  movement may be a flick.

**A host of their own.** The files of the way are not in the repository, and come to
the reader of https://ngx.mruby.org from a host that is made for many large files
(`film/reel/source.json`, `film/host.js`). The site has all of them as well. When
that host has sent nothing for 2.5 seconds, does not have a file, or sends one that is
not as long as the index says, the page takes the files from the site. A copy of the
page elsewhere does so from the start.

**Three sizes.** Each picture of the way is there small (960 by 480, or 480 by
960 on a phone), full (1920 by 960, or 720 by 1440) and fine: 3840 by 1920, and 1344
by 2688 for a phone and a tablet that stands upright. A window gets the smallest size
from the full one on that it shows at most 1.25 times as large as it is. A device that
names less than 4 GB of memory gets no fine ones, and a line that the browser knows as
slow (2G or 3G) the small ones only. All sizes are there in H.265, up to the full one
in AV1 for a wide window, and the small one in AV1 for a tall one. The browser gets
H.265, or AV1 when it cannot play that, or when only AV1 saves its battery. Within all
of this, how fast files have come so far, how fast the device takes them apart and how
fast the reader goes say whether the size of the window or a smaller one comes next
(`film/line.js`):

- Up to 2 Mbit/s only the small files come, and a reader who rests gets eight
  of them ahead.
- Up to 4 Mbit/s a larger file comes when there is much more time than it needs,
  and none follows a small one.
- On a faster line the files in the size of the window come at once, or take the
  place of smaller ones. That is so for a fast reader, too, where a larger file
  comes less than 0.09 seconds later than a small one. The time until the server
  answers counts for itself: it is the same for all of them, and says nothing
  about the line.
- Only the small ones come where the browser has seen that the line is slow.
  Chromium says so. Safari and Firefox do not, and there the speed alone decides.
  Where the reader rests, the larger picture still comes.
- The fine files come ahead only where the line needs at most 0.11 seconds for one
  of them, and the device as well. A finger may start at any moment, and is through
  a file in 0.17. Otherwise the full ones come ahead, and where the reader rests,
  the fine one of the moment.
- A reader who is faster than the line gets files further on, and what the
  reader has passed is not waited for.
- Whoever has flicked through a part of the way will do it again, and is through all
  that is there in no time. So on a fast line, the small files of the next runs come
  then, right after the next two: up to fourteen, as many as come in 0.2 seconds.
  While somebody flicks, no fine file is asked for, and none that would come when its
  run is over. The device takes that picture apart first which will be seen when it is
  ready, 30 ms later.
- A small picture beside larger ones is seen as a blur. While a larger file of its run
  is on its way, and a larger picture is at most six away, the machine keeps the colors of
  that one.

**All pixels are drawn**, up to 9.5 million, more than a screen of 3840 by 2160
has. A device that cannot draw them draws fewer while the picture moves
(`film/ease.js`): a softer picture that moves is better than a
sharp one that jerks. A file brings six pictures at once.
The work for one goes over two frames of the screen, its colors and then its map, and
the next one begins when it is finished, because two or three of them in one frame make it
long. Where a reader moves the page, the two of the moment do not wait, nor do any while a
finger flicks through the way. Where it goes on by itself, no frame gets more than one
(`film/reel.js`). A picture is kept
on the graphics processor as its light in full and its color in a quarter of the
pixels, which is what the file has, 1.5 bytes a pixel and not 4 (`film/screen.js`).

**Who flicks through it sees where the camera is.** A finger passes a file in 0.05
seconds, and a device needs longer to take its pictures apart. Then only the
first picture of each file is taken apart, which is a whole one, and the machine
goes on with its colors. Without that, the device gives up each file before
a picture of it is seen. One picture is always there: the last one goes when another
has come. `test-home-reel.mjs` flicks through the film without a browser, with a
device that needs 6 ms for a picture.

`test-home-line.mjs` goes the whole way on lines of different speed: at
1.6 Mbit/s the picture of the moment is missing for at most 5% of the time when
the page goes on by itself, and for at most 10% for a reader who goes through it
in half a minute, and at 50 Mbit/s a full picture is there for at least 90% of
the time.

Nothing but the files of the way comes from another origin, and there is no
library. The photographs are in the repository, but not in its source archives and
tarballs (`src/home-page/.gitattributes`), because nobody needs them to build ngx_mruby.

## Color and typography

The steel palette and the previous faces were replaced on 2026-12-08
because they were difficult to read. Light mode now uses a
white page, near-black text and neutral gray surfaces. Dark mode uses a
neutral charcoal page and light text; in dark mode no color is `#000000`
and the surface is lighter than the page (`check-styles.mjs`). A restrained ruby accent identifies
the primary action and focus; it is not an annotation
system for code. All colors come from `tokens.css` in both themes. The home
page has a palette of its own, the same in both themes (`data-home` in
`tokens.css`): the black of the studio, a warm white and one gray, so that
the only strong colors are those of the machine
([The world of the home page](#the-world-of-the-home-page)).

English uses the platform's system-ui sans-serif. Japanese prefers the
platform faces Hiragino Kaku Gothic ProN, Hiragino Sans and Yu Gothic, then
the bundled Noto Sans JP fallback. No external font URL is loaded. Code
uses SFMono-Regular, Menlo, Consolas and the platform monospace fallback.
The monospace face is for code, `kbd`, the wordmark and the numbers of
table cells and measurements (the class `num`); column headers and numbers
in prose keep the text face with tabular figures (`check-styles.mjs` fails
on other text in the monospace face). Without JavaScript the OS setting
(`prefers-color-scheme`) chooses the theme; the theme button keeps the
reader's choice (`check-styles.mjs` loads pages with JavaScript off in
both color schemes).

The owner supplied a reading-focused article reference on 2026-12-08.
Its useful relationships apply to the documentation:
17px body text, line height 2 and a 680px maximum reading measure.
On documentation pages at 1440px, a line of English body text holds at most 90 characters, and
one of Japanese body text at most 40 Japanese characters with a line
height of 1.75 to 2.0 (`check-styles.mjs`, `check-japanese-lines.mjs`).
Paragraphs in long documents have 24px between them. The document h1/h2/h3 scale is 30/22/19px, with line heights
1.5/1.6/1.6, and weight 700. The headings of the Japanese release notes
are worded so that no last line holds one or two characters at that
weight, in both faces and both patterns. Sections have 96px above,
subsections 36px, and headings 12px below. Navigation and code retain
15px. Tables in the documentation content (the table and its header and
data cells) take the size and line height of navigation. Code keeps a 1.5 line height. The root font
size stays at the browser default; rem text follows text enlargement.

The words of the home page are set in Hiragino Sans on the devices of Apple,
and elsewhere in ngx Sans: the letters of Noto Sans JP that the page writes,
in two weights, cut out and served from the site
(`src/home-page/fonts/`, about 105 kB). The letters of the first screen are in
the page itself as well (10 kB), so that its first paint has them. A file comes
later: the title would change from the letters of the system to its own, and
its size with them, before the eyes of the reader. No device of Apple shows
that, because Hiragino Sans is there. The name of the software in the header has the
monospaced face of the system. The large lines of the page have the
weight 700, and everything else, the name of the software included, 400 or 600. Their
sizes depend on the window and are in `src/home-page/home.css`; the front
matter above has those of a wide window, and no other page uses them. A line
of these words never breaks: `text.mjs` gives each line, and its size follows
from the longest one. Small words have 14px to 20px, with the usual size of
text. What is written on the machine is a part of its pictures.
No text uses `text-wrap: pretty` or `balance`, because the engines wrap
such text differently (`check-css.mjs` fails on either in the built CSS,
and `check-styles.mjs` on the computed style of English blocks). The h2 of
Japanese pages carry `<wbr>` at their phrase boundaries in the source and
break only there (`word-break: keep-all`); `keep-all` and `auto-phrase`
apply only to those h2, to diagram labels and to the prompts that a page
shows ([Handing a page to an agent](#handing-a-page-to-an-agent);
`check-css.mjs`), and no
`<title>`, h1, sidebar or table-of-contents entry or heading `id` under
`/ja/` holds the text `wbr` (`check-japanese.mjs`).
Documentation titles may take two lines on phones. No title or edited paragraph ends in only
one or two characters. Reword rather than insert a forced paragraph break.
Check Japanese in both Noto and Hiragino. Source-only links below each guide example form a named navigation group
in the 14px caption role, without bullets or resting underlines. The code
itself retains its filename title.

Inline links retain a 1px underline, offset 0.25em from the text, in a subdued neutral
color (the link-underline token); hover uses the text color. The links of
the header, the menu and the footer have no resting underline. Hover
underlines them, and keyboard focus keeps its visible ring. Do not remove underlines from arbitrary prose lists.
Meaning and availability do not depend on color alone.
WCAG 2.2 AA contrast is checked in both themes, including text on code
surfaces and control boundaries. Syntax uses at most four colors in
addition to text and comments, each at least 40 degrees of hue (OKLCH)
from `accent-text` (`contrast.py`). No gradients, shadows, glows, blurred
backdrops (`backdrop-filter`, which `check-styles.mjs` fails on) or textures,
but for the gradients inside [the pictures of the home page](#the-pictures-of-the-home-page)
and the light that shows its headings.
No box has a line on one side only, such as a bar on the start or end edge
of a card, note, quote or marked code line; a rule above or below a block
is a separator (`check-styles.mjs`: no border on the left or right of a
box without one on the other side).

## Layout

On the documentation pages, the header logo, the reading content and the
footer share the left edge of the centered 1120px site container, with 24px
desktop and 20px phone gutters. Margins, paddings and
gaps take the `spacing` steps of the front matter, and the 20px gutter at
640px and below (`check-styles.mjs`). Prose and code of the documentation
remain at most 680px wide and left aligned; they do not become a separately
centered column.

On the home page the machine fills the whole window. The header, the title,
the headings and the footer share one left edge (`--edge` in `home.css`: 5.8%
of a wide window, 20px on a phone). In a window of 53.75em or more that is 4:3
or wider, the words stand in the dark beside the machine, at the middle of its
height. In every other window they stand below it, and the machine above them:
the whole engine lies between the header and the title, and a scene between the
header and its heading (`frameOf` in `film/plan.js`; `test-home-page.mjs` goes
through the windows). A window whose width is at most 0.85 of its height gets
the tall pictures: that of a phone, and that of a tablet that stands upright,
also with the bars of its browser. In a window of another shape, a picture is cut
at its sides, or ends in the dark inside the window. The whole way is as long as
12.2 windows. The page of parts is at most 7,000px high at 1440px and 5,500px at
402px. A press on a button moves nothing, at 100% and 200% text
(`check-home-interaction.mjs`). Review whole adjacent sections, not
isolated component crops. Documentation uses
the same 680px measure for prose, code and figures, with the existing
sidebars alongside on wide screens. Its outline and matching introduction
make the route through long examples visible; all three regions end before
the footer.

In the documentation, a reader never has to jump from a left heading to a
right paragraph and back to a left code block. Configuration and Ruby are successive steps,
not a comparison. This order holds on desktop and phones. The shared
section/subsection roles are 96px and 36px, with 12px below headings.
Chapter gaps must exceed explanation-to-code gaps. A neat outline or a
no-overflow result is insufficient evidence of readable grouping.

At 402px the longest line of a Japanese text block of two or more lines
ends less than 2em from the block's right edge, and an h2 takes at most
two lines and ends less than 6em from it; a line ends farther only when
the next line starts with a unit that did not fit, and then by less than
that unit plus 1em, since a name does not break inside
([Code, identifiers and lists that read the same on a phone](#code-identifiers-and-lists-that-read-the-same-on-a-phone);
`check-japanese-lines.mjs`, `check-styles.mjs`).

## Components and interactions

The header is the same on every page of the documentation and holds six
items: the logo and wordmark, Docs, search, the theme button, the language
link and GitHub. The home page has a header of its own, with the logo, Docs but
on a phone, the language link and the button that opens the topics, and no
menu ([The home page](#the-home-page)). They are
plain: text links in the size of navigation without weight, border
or underline, and round buttons that show an icon and get a surface on
hover. At 640px and below the header holds the logo, Docs and search beside
the menu button (`check-styles.mjs`), and at 359px and below Docs is in the
menu only. That width counts in the reader's text size, so at 402px it is so
from about 115% text on, and at 320px with 200% text the logo stands without the
name (`check-home-interaction.mjs`). The menu begins with one line of what the header
leaves out: the language link first, GitHub, and the theme button with its name.
On the pages with a sidebar, the sidebar is below that line until 50em, and its
groups are the sections; on the others the links to Docs, Releases, Security and
Contributing are. Icons are
drawn with one line of 1.75. The search button has no visible label or
shortcut; its name and the shortcut are given to assistive technology, and
the shortcut works. The language link leads
to the same page in the other language, and `/` answers in English whatever the
browser's language (`check-language-links.mjs`).

### Lists to choose from

The sidebar, the menu, the outline of a page, the topics of the home page and the
links of a footer are lists: a reader looks for one line in them. Their order comes
from where the text stands, and not from rules, frames or signs.

- **One edge.** All texts of a list begin where the logo or the heading above them
  does, the pages of a group as well as its name. Only a second level, in the outline,
  goes in, by 16px. An icon begins there with what one sees of it.
- **One height.** All lines of a list are as high: 36px beside a page on a computer,
  so that the sidebar, the notice above the title and the outline begin with one common
  line, and 44px for a finger. A text that needs two lines has them 20px apart, much
  closer than it is to the next text.
- **Groups by distance.** What belongs together stands together, and 16px more than
  between two lines lie before the next group, or less in the ruby of a low window. No
  rule separates two lines.
- **Two strengths.** What one can choose has the color of text. The name of an open
  group is only a label: smaller and muted. A closed group is something to choose, too.
- **The current line** has the weight 600 on a quiet ground, which goes out by 8px to
  both sides of the text. The outline, where it changes while one reads, has no ground.
- **Signs stand where they mean something.** Whether a group is open is said right behind
  its name. The outline has no visible heading, because its first line says what it is.
- **Links below each other.** On a phone, the links of a footer stand in two columns.
  One after the other they broke wherever a line was full.

### The footer

The footer is the same on every page of the documentation, one or two lines
without headings, and two columns on a phone:
Releases, the documentation of the other version, Security, Contributing and
`llms.txt`, then who leads the project, the copyright and the license. A
page made from a Markdown source adds the link to it and its date. The
version link is in the footer, not in the header or the menu
(`check-project-badges.mjs`). The
`/v2/` index pages carry a strip of development-practice badges below the
title and its row for agents: the workflows that test and check the branch that the page
describes, OpenSSF Best Practices and the license (`check-project-badges.mjs`). No
other page shows a badge. The badges show concrete practices; the
strip carries no aggregate score.

Until the stable `v3.0.0` tag exists, every v3 page but the home pages has
a localized `data-banner="v3"` notice before the title, including
untranslated pages and the not-found page. It names v3 as in development,
v2 as the current stable release, and links to `/v2/` or `/v2/ja/`.
Use the existing navigation text role on a neutral background, 12px vertical
padding and the same width and gutters as the content: the reading column
on the documentation pages, and the common container
(`--site-content-width`) on the not-found page, which has no
sidebar and whose header, content and footer share that container's
edges. The notice and the content share their left and right edges; on
the not-found page at 1440px the notice and the 404 heading start at the
same x, and on phones the hero centers its text in the same box. The
notice scrolls away with the page; no alert role, close button or strong
rule competes with the title. Keep the documentation link together on
phones. 
The home pages name both versions at their foot instead
(`data-banner="versions"`), with the version numbers as links.

An unreleased release-note page keeps its separate `data-banner="unreleased"`
message immediately below the line notice, with 8px between them in one
neutral area. It still names the latest pre-release and stable tag and links
to GitHub releases. Other page-specific notices follow the line notice.
All notices stay out of the search index. The existing v2 notice is unchanged.
The same development status and the individual unreleased-note status stay
in the Markdown exports and `llms-full.txt`; `llms.txt` names the release
line and links to its own version/language documents. These files reuse
canonical content and source metadata. The llms text files include a UTF-8
BOM so Japanese stays readable when a static host omits its charset. HTML discovery links are in the head,
so they do not add controls or interrupt the visible reading order; the
one visible entry is the row of [Handing a page to an agent](#handing-a-page-to-an-agent).

Code is real text, with a filename/language title and a copy button. It
soft-wraps at token boundaries with a hanging indent; copied bytes remain
the original source. No fake terminal chrome, typing animation, trace
outlines or red result marks. An excerpt must not imply it runs by itself.
The complete example and test remain linked immediately after it.

The copy icon is 16px inside a compact 32px visible surface and a fixed
44px touch target. Localized success feedback is anchored over the title
row and outside normal flow. Clicking must not move or resize the title,
button, code or following content, including at 200% text size. Inspect the
visible success state, its disappearance, keyboard activation and copied
bytes; an idle screenshot or byte-only test cannot establish this.

Controls use 8px radii, small informational frames 4px, code and tables 0,
and round header controls 999px. Header controls have 44px targets; all
links have at least 24px targets. Navigation, search, language and theme
selection continue to work with keyboard focus. Every element that takes
the focus shows a focus ring, and the fixed header does not cover it
(`check-focus.mjs`). Pages can be read without
JavaScript; navigation is not counted as a demo control.

Only state changes transition, for 150ms. No entrance, scroll or routing
animation, but for the motion of [the home page](#the-way-through-the-home-page).
A transition moves only color, background color, border color, opacity or
transform, and none takes more than 200ms, but for the cards of
the home page and for what goes into its ruby (`check-css.mjs` names them and
their times, `check-styles.mjs` measures them). Reduced motion removes transitions. Tables retain readable
identifiers and may scroll within their own container where needed;
ordinary code and page content do not require horizontal scrolling. Search
result titles and excerpts wrap inside the dialog, including on mobile;
the header control's single-line label must not affect the results. The
mobile input leaves room for the cancel label in each language, including
the focus outline.

### Handing a page to an agent

Adopted on 2026-12-24. The documentation is long, and an agent reads it
for the person who came to the page. One row directly below the title of
every page made from a Markdown source hands the page over, in both
versions and both languages, the release notes and the reference included:
a reader finds the same controls in the same place on every page. The home
pages have asks of their own (below), and the not-found page has no
Markdown and no such row.

From the left, the row holds:

1. **Copy prompt** (プロンプトをコピー), the one control with a border. It
   copies a request that names the page's Markdown and the `llms.txt` of
   its version and language, and shows the copied text over the page below
   the row, so that nobody pastes a text unseen.
2. **Copy page** (ページをコピー), which copies the page's Markdown file
   byte for byte. It fetches the file when it is pressed, so a long page
   costs nothing before.
3. **Open in Claude Code** and **Open in Codex** (Claude Codeで開く,
   Codexで開く), links that put the same request into the input box of the
   app, where the reader sends it. They are for computers and leave the
   row at 640px and below.

The row has no explanation and no heading. It uses the navigation size, 44px
targets, 12px below the title and 36px above the text; the text controls
are muted and underlined like links in prose. The pressed control says what
happened in its own label, in a box of the same size, and a status message
says it to screen readers: コピーしました (Copied) for two seconds, コピー中
(Copying) when the Markdown takes longer than 0.4 seconds, and コピー失敗
(Failed) while the text to copy by hand is shown. That text is the
request or the Markdown, selected, when the browser refuses the clipboard,
and the URL of the Markdown when the file cannot be fetched. Nothing else
on the page moves, also at 200% text. The last press counts: it ends the
request of an earlier one. Escape, a click elsewhere or moving the focus on
closes the shown text. Without JavaScript the two copy controls give way to
a link to the Markdown, before the first paint. The row is not printed.

There are four requests, by the task that the page serves: run ngx_mruby,
configure nginx, move to a version, and everything else
(`promptKind` in `site/scripts/lib/page-actions.mjs`; a page of a new group
stops the build until it has one). Each asks the reader for the goal or
the decisions, and asks the agent to show its work before it runs or changes
anything. What to ask for is in the request; the Markdown holds facts and
steps only, never an instruction to the agent that reads it.

The request to move asks for "this version" (この版) only on the notes of the
newest stable release, on those of v3.0.0 until it has its tag, and on the
guide for the move to v3. The other release notes ask for "a newer version"
(新しい版), because a release that a newer one replaced can have a published
vulnerability. On `/v2/` the newest release is that of v2. The build reads
the git tags, so the wording follows a release (`namesMoveTarget` in
`site/scripts/lib/release-notes.mjs`).

Names of other companies' products are plain text, in the wording that
says what the link does. No logo, no color or type of theirs, and nothing
that reads as a partnership. A link that opens an app uses a form that its
maker documents, and only when that documentation says that the link fills
the input box, not that it sends the text; the comment in
`page-actions.mjs` names the pages read.

**The home page** has asks of its own, one for each topic that a reader may want
to talk over ([The asks of the home page](#the-asks-of-the-home-page)).

`check-page-actions.mjs` checks every page: the row, its request, its links
and the files they name in the built HTML, and in Chromium the exact text
that each button puts on the clipboard. It compares the release notes that
say "this version" with the git tags. On five pages, in both patterns, it
also checks the keyboard, the layout at 100% and 200% text, a refused
clipboard, a Markdown file that is slow or missing, the printed page and
the page without JavaScript.

<a id="reading-the-planned-use-cases"></a>

### Documentation and planned use cases

The documentation index links to the gateway roadmap. The two edge-control
guides link each planned use to its own row in the proposal ledger. Their
status and evidence stay with those links. The home page shows no planned
use.

The documentation index is the entry to every guide, reference and concept
(`check-home.mjs` fails when one is missing in either language), and marks
what is only in development or since which pre-release it exists. It groups
links by task. Give these shorter groups
48px between sections and 24px before a subsection. The English and
Japanese indexes share their heading levels and destinations. Separate
planned work from procedures that can be tried. In the example proxy
guide, starting the containers and sending the request have separate
copy controls.

The header uses the page background. The document sidebar covers the site
sections, so from 50em, where it stands beside the page, it omits the
duplicate section menu. Open the group containing the current document.
Other groups are native disclosures, usable with the keyboard and with
JavaScript off.

### Sharing and README identity

Two product-level sharing cards: `ngx-mruby-share-stable-2.png` for the v2
pages under `/v2/` ("Ruby inside nginx. HTTP and stream.") and
`ngx-mruby-share-v3-5.png` for the v3 pages in both languages and the README.
They make no performance claim; page titles, descriptions and canonical URLs
stay page-specific. The one for v3 shows the engine of the home page in its
first paint, with the logo and the English title of `src/home-page/text.mjs` in
the dark beside it, and "v3, in development" below them until v3.0.0. A change
of the engine, of the title or of the state needs a new card. The one for v2 has the flat C mark in the
ruby accent, the light palette of `tokens.css`, Schibsted Grotesk and the Geist
Mono wordmark, with no gradient. `site/scripts/render-brand.mjs` draws both.
Run `node scripts/render-brand.mjs` and `node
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

## Code, identifiers and lists that read the same on a phone

Adopted on 2026-12-07.

Between the rebrand (2026-12-08) and 2026-12-24, the home pages had a measured
table, the one exception to "Stacked or scrolling tables" under "Not adopted"
below. They have no table now, and no exception is left.

The review of the screens of #934 found six places where a reader at 402 px
cannot do what the page asks: read an identifier as one word, tell a
continued line of code from a new line, read the numbers of the table of
instructions per request as separate columns, see the same example the same
length in both languages, find the guides in the order in which the
documentation index presents them, and tell the ten links of the future use
cases apart. Four of the changes were decided on 2026-12-07: the right
edge gives way to an identifier, column headers take the text face, code
takes the same line height in Japanese, and wrapped code takes a hanging
indent, with the visual lines that it adds. The amount of the indent, three characters, was chosen
by measurement, below. A review of #939 found the faults that this section
also records as fixed: the caps of the indent, the lines of spaces in
wrapped code, the time of a theme switch, the destination and the names of
the use-case links, and the right-edge exception. This section records the sources
read, the principles adopted and not adopted, and the measurements; the
earlier rules that it changed were rewritten where they stood in the site
proposal (now `docs/proposals/archive/site.md`) and in
[Documentation and planned use cases](#documentation-and-planned-use-cases). Values were measured in WebKit at 402 by 664 px and in Chromium at
1440 by 900 px (patterns of [Site design acceptance](#site-design-acceptance)), with the Japanese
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
  phone; the samples that the home page had then held 33 and 35 at 402 px,
  and a narrow cap there put lines indented by 4 left of their text). Both caps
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
  number in a data cell stays monospace (monospace for code and numbers, [Color and typography](#color-and-typography)).
- **Numbers in adjacent columns are visibly apart.** Larger cell margins
  are the most effective way to make a dense table legible (Butterick).
  The home table keeps 402 px without scrolling and adds `--space-4`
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
  marks end 6 px from the edge, inside the 20 px gutter of [Layout](#layout).
- **`--space-5` in every column of the home table.** It widened the
  English table to 327 px and scrolled the page sideways at 320 and 340 px.
- **Stacked or scrolling tables** (U.S. Web Design System; Digital
  Agency). The decision of 2026-11-25 keeps this table at 402 px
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
  (monospace for code and numbers, [Color and typography](#color-and-typography)).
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
  that fits its block; the exception of the right edge ([Layout](#layout)), with the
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
- `check-home.mjs`: the built edge-control guides link every row of the
  ledger, the English one with the name of the row and the Japanese one
  with 「…」の行を英語で読む： and that name.

## Acceptance and evidence

Read this file, AGENTS.md “Presenting v3” and “The site”, [Site design acceptance](#site-design-acceptance)
below, and `docs/ja/glossary.md` before
editing. The shared interface-design-review procedure is applied with
these project decisions. The public work record uses repository-relative
paths, never personal paths or unrelated product names.

Render English and Japanese home pages at 1440 and 2000px in Chromium and
402px in WebKit, on a computer with a graphics processor, and the
parts of the home page below each other, in the three paints. Also inspect the install/docs
journey, a guide, a reference and a v2 page, light and dark. The 2000px capture is the explicit
2026-12-08 acceptance request; routine checks retain their two patterns.
Inspect actual screenshots, not just measured boxes. Read each section
from heading through its paragraph, code and sources, then into the next
section. On the home page, look at the parts below each other first, then at the first second after
the load, at the page while it goes on by itself, and while one scrolls down and up again. Check the copy success state
as well as the idle state. Give a separate
reviewer the pages before the implementation rationale and record what
they understand, where current features stop and what they would do next.

Run `npm run check:ci` on the committed head (`npm run check:home` for a change
of the home pages alone, before or after the merge: "The site" in `AGENTS.md`), and Japanese line checks in both Hiragino and Noto. Preserve meaningful coverage while replacing tests
for removed demos with static example, copy, no-JavaScript, link, alignment
and full-width footer checks. Paragraph orphan checks supplement the
existing heading tests. Record commands, commits, images and unresolved
issues in the draft PR. Images may be attached to that PR as requested on
2026-12-08; keep raw screenshots out of source history.

The owner approves the rendered screens of a new design before the merge: a
page that gets another structure, look or message. An independent review and
green checks do not replace that approval. A correction within a design that has
been approved goes out first, and its screens before and after are shown when it
is there.

## Site design acceptance

Read this section when starting or resuming site work, before changing content
or layout, and before presenting or publishing the result. It applies to the
homepage, trial path, documentation navigation, examples and version entry
pages. These are the sessions' working procedures; they do not change the
repository's authorization, security, review or merge rules.

**Choose the references for the job.** The middleware survey in #954
records the homepage and documentation patterns it observed. "Reference observations" in
this file records the references for the current design. When a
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

**Make the current implementation intelligible.** A person should
understand from the pictures of the home page, without a sentence, what
comes in, who decides and what comes out, and find how to ask an agent for
it. Detailed builds, code examples and limits are in the guides, which
an agent reads. Give v2 a clear entry and mark the v3 pre-release as such.
Show planned MCP behavior with its development status, and check the
bounds of any claim about API formats, provider compatibility, spending
limits or performance against the canonical guide and evidence.

Follow this file for the colors, type, shapes, motion and components,
and judge the background, typography, controls and diagrams together. Personal reference photographs are not public
assets. Motion must help explain a real state or flow and retain its meaning
when reduced motion is enabled. Do not add decorative left-edge lines.
Read [Layout and type hierarchy](#layout-and-type-hierarchy) for shared roles.

**Read a continuous section, including temporary states.** The reading-order
correction of 2026-12-08 in this file supersedes the earlier paired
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
does not count. For a picture of the home page, ask first with its words
covered what goes where and what came back, then with the words what the
software is and who decides. Missing or wrong answers block design
acceptance; redraw the picture or restructure the relevant content rather
than adding another label to explain it.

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
No other widths, browsers or font combinations are added. The one exception
is the home page, whose words stand over a picture that fills the window:
`check-home-interaction.mjs` measures it in ten more windows in both
engines (a small phone, a phone without the bars of its browser, one on
its side, tablets both ways, a small window of a computer, half of a large
screen and all of it), because a word that is in its place in one window can lie
on the machine in another. `check-home-film.mjs` reads the contrast of its words
in eight windows. The mobile
pattern is 402px since the replacement of Starlight (#713). The content area has
a fixed width, so a correct
rendering at full screen is what the PC pattern establishes. The runtime
prefers system Japanese fonts, with bundled Noto Sans JP as a fallback.
Measure both Hiragino Sans (`--ja-face hiragino`) and Noto Sans JP
(`--ja-face noto`). Shared rem roles use the browser default root size,
including on phones, and respect text enlargement.
`site/scripts/lib/patterns.mjs` holds the two patterns. The scripts measure
each engine in its own pattern. Use the iPhone pattern to measure the
narrow-screen guidance of [Layout](#layout).

**Get the owner's approval on rendered screens** of a new design (a correction
within an approved one is shown when it is published, "Acceptance and evidence").
Keep it as a draft during checks and review. Show the ordered English and Japanese
pages on desktop at 1440 and 2000 px and on a 402 px phone, in light and
dark modes. Include the affected guide and stable entry when the shared
layout changes. The owner approves the rendered design before merge.
The additional desktop screenshot belongs to visual review. The automated
layout patterns are the two defined above.

**Leave a reproducible checkpoint.** In the PR, record the rule sections read,
content outline and evidence, reference observations, tested head, actual URLs
and viewport sizes, contextual images, the reviewer's answers, issues resolved
and checks not run. No CI job runs the browser checks: the run of `npm run
check:ci`, or of `npm run check:home` where that is enough, on the tested head
or, for the home pages alone, on the merge commit,
with its last lines, is the evidence of the automated checks, and the reviewer checks that it is quoted for that head. A follow-up review can focus on changed or unresolved
areas; do not repeat unchanged successful tests just to increase a count.
Before handoff, confirm AGENTS/CLAUDE/DEVELOPMENT links still reach these rules
and update HANDOFF when its queue or the work in progress changes. Do not mark the whole design complete while known
reader-comprehension problems remain.

## Layout and type hierarchy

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
| Words of the home page | `src/home-page/home.css`, which no other page loads |
| Section heading | `--text-h2` / `h2` |
| Item or peer diagram heading | `--text-h3` / `h3` |
| Body and primary control | `--text-body` |
| Supporting note, provenance or availability | `--text-caption` |
| Code | `--text-code` (the existing `--text-nav` size) |
| Navigation | `--text-nav` |

The same role has the same size within each language and breakpoint. Keep
responsive title values in the token file, not in component styles; the home
page, whose sizes depend on the shape of the window, has its own file. Establish
importance through placement, spacing and restrained font weight before adding
a size. A new role or size needs an explicit reason, a shared token and visual
review; no one-off component size. In the documentation, removing redundant
labels must not remove version status, unimplemented limitations, code
provenance or useful instructions. The home page keeps the version status;
the rest is in the documentation that its asks name.

Apply the independent first-reading and actual-page review in
[Site design acceptance](#site-design-acceptance). During the subsequent type
review, compare peer heading/control roles and their computed sizes. For every
arrow or secondary label, identify the information lost without it; remove it
or fix the layout when the answer is none.

## Reference observations

The middleware survey of 2026-12-08 is in
`docs/proposals/archive/site-middleware-oss.md`. This rebuild also inspected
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

### A home page of pictures, 2026-12-24

Twenty-six public sites of infrastructure software, documentation and agent
tools were read on this date at 1440px and 402px. What the present home page
takes from them:

- A title that names the kind of software is understood without a picture
  ([Agent Router](https://theagentrouter.ai/), [Hono](https://hono.dev/)); a
  title that names a benefit is not, even with one. So the title still says
  what the software is. Since 2026-12-26 it is "An AI gateway inside nginx,
  scripted in Ruby".
- A drawing with the way in, the software in the middle and the ways out is
  understood ([agentgateway](https://agentgateway.dev/),
  [NATS](https://nats.io/)). NATS draws it in SVG of a few kilobytes that
  means the same when it stands still. An abstract picture that would fit
  another product tells nothing, and a small screenshot of a tool cannot be
  read.
- Several sites give a person one short prompt that names a document for the
  agent, beside or under the main button
  ([Cloudflare](https://developers.cloudflare.com/),
  [Fly.io](https://fly.io/), [Vercel](https://vercel.com/docs)).

Not taken: repeating motion, a recorded terminal, logos of other companies,
and an instruction to the agent inside the documents.

### One machine instead of line drawings, 2026-12-26

The line drawings were compared with the first screens of the sites above.
Every one of these sites explains itself with boxes, lines and a dark or white
ground, so another drawing of that kind could not be told from them, however
clear it was. A painted engine with a ruby at its center can: it carries the
two names in one picture, engine x and Ruby, and gives a reason to go down.
Taken from the painting of scale models: a dark metallic main color with gold
and one candy red, panel lines, small technical markings that name real
parts, and the light of a studio.

Not taken: parts, emblems or names of existing models and makers, a video, a
library for 3D, and a page that takes over the scrolling.

### Reading-order correction, 2026-12-08

The deployed overview was difficult to read: headings and
paragraphs were disconnected, example reading order was unclear, repeated
rows left large gaps, and copy feedback shifted the code. The earlier
acceptance emphasized aligned outer edges, absence of overflow and copied
bytes; it missed semantic proximity and the transient success state. The
reading column and interaction checks above replace those insufficient
criteria, while retaining the checks for links, accessibility and source
correctness.

[Caddy's reverse-proxy section](https://caddyserver.com/#reverse-proxy) was
read at 1440px and 402px on 2026-12-08. Its subheadings sit directly above
their explanations, with one shared configuration example. Adopt that
proximity, not its animated/hover-dependent code treatment or large visual
separators. The owner-provided article reference was also rendered at both
widths; its continuous reading axis and spacing determine this correction.
The supplied article text and personal screenshots are not site assets.

[Traefik's service guide](https://doc.traefik.io/traefik/expose/overview/)
and [Agent Router](https://theagentrouter.ai/) were examined through their
public HTML and CSS on that date. Their task-specific guide destinations
support separating navigation from running explanations. They were not
claimed as in-app browser visual reviews.

### Short homepage and visible content groups, 2026-12-08

The next reading review found that the release panel still separated its
labels and links, every link carried the same strong underline, and the
long page mixed an overview with detailed build and code tutorials. The
owner also could not tell the whole structure, current position or what
would come next while reading. The earlier acceptance checked example
order but missed the complete page and its metadata/directory regions.

That homepage kept the direction, current capabilities, one quick
start and grouped document destinations, until 2026-12-24. Detailed
examples live in `docs/guides/proxy-examples.md` and its Japanese
translation. The common site axis replaced the earlier centered-home rules.
Reviewers must read the full home-to-guide journey, find the stable release
and a reference without scanning an undifferentiated list, and identify
which example they are reading and which follows. Review all three
viewport widths in both themes; machine checks do not establish this alone.

# The pictures of the home page

The programs in this folder make the pictures of the home page: one engine,
photographed for the first screen, and a way around and through it for
everything below ([The home page](../DESIGN.md#the-home-page)). The build and
the checks of the site do not run them. Run them when the engine, a paint, a
lamp or the way changes.

| Folder | Makes | Where the page has it |
|---|---|---|
| `engine/` | the photographs of the first screen: `see-*`, `gem1-*`, `seed-see-*`, `source.json` | `src/home-page/stills/` |
| `film/` | the pictures of the way, the shape of the machine that moves between them, before and after of each scene, and the tables for the other two paints | `src/home-page/film/` and `src/home-page/stills/panel-*` |
| `samples/` | the round samples of the three paints: `samples.*` | `src/home-page/stills/` |

All of them show the engine of `engine/model/`: its shapes, decals, paints
and cameras. After a change there, `check-home.mjs` fails until the
photographs have been made again: it compares the mark of the engine with the
one in `source.json`.

## What you need

- Node.js at the version of `site/.node-version`, and in `site/`
  `npm ci --ignore-scripts` and `npx playwright install chromium`.
- Blender 5.3. The pictures were made with 5.3.1, whose own encoders also
  write the files of the way.
- A graphics processor that Cycles can use, and 16 GB of memory that nothing else
  needs. Make one form and one paint after the other.

| Variable | What it is | Default |
|---|---|---|
| `BLENDER` | the program file of Blender | `blender` on `PATH`, then its usual place on macOS |
| `WORK_DIR` | what one step leaves for the next one, up to 16 GB. It can be deleted afterwards. | `site/art/work` |
| `STILLS_DIR` | where the photographs go | `site/src/home-page/stills` |
| `FILM_DIR` | where the pictures of the way go | `site/src/home-page/film` |

Set the last two to other folders to compare new pictures with the ones that
are there first. Cycles does not give the same bits twice on a graphics
processor, so new files differ from the old ones by a few bytes.

## The engine

`node site/art/engine/make.mjs`, from the root of the repository, runs the
first four steps, in about an hour.

| Command | Time | Writes |
|---|---|---|
| `make.mjs export` | 3 s | shapes, paints, decals and cameras for Blender. The other folders need them, too. |
| `make.mjs render [VIEW] [PAINT]` | 6 min each | `VIEW-PAINT.front.exr`, `.rear.exr` and `.ruby.exr`: the light of each lamp on its own |
| `make.mjs finish [VIEW] [PAINT]` | 25 s each | `VIEW-PAINT.STATE.f32`: finished, still in the size of the render |
| `make.mjs encode [VIEW] [PAINT]` | 1 min each | the files of the page. `source.json` only when VIEW and PAINT are left out. |
| `make.mjs draft see-pc midnight` | 30 s | `draft/see-pc-midnight.png`, small and quick, to judge a change |

VIEW is `see-pc` or `see-phone`, and PAINT `midnight`, `gunmetal` or `candy`.

| To change | Look in |
|---|---|
| shapes, decals, paints, the camera | `engine/model/` |
| lamps, floor, ruby, blur | `engine/blender/look.py` |
| the shape and the glass of the ruby | `engine/model/ruby.js`, and `stone_material()` in `engine/blender/scene.py` |
| how a paint is built, and its numbers in a photograph | `lib/materials.py` |
| which lights are on, the red light, from light to color | `engine/finish.mjs` |
| the size of the renders | `engine/views.mjs` |
| widths, qualities, the glow of the ruby | `engine/encode.mjs` |

`home.css` has the place of the glow as well (`.glow`), which `encode` prints.

## The way around the engine

The way has a time of its own, from 0 to 120, and a wide and a tall form with
a camera of their own. `src/home-page/film/plan.js` says which time belongs
to a scroll position, and when the words of a scene are there.

`node site/art/film/make.mjs STEP [FORM]`, with `pc` or `phone` for FORM:

| Step | Time for a form | Writes |
|---|---|---|
| `machine` | 4 min | `FORM-machine.bin` among the files of the page: the shape of the machine with few triangles, where each part and the camera are on the whole way, and the lights that fly. The page draws the machine at every moment, and takes the colors from the pictures before and after it. |
| `pace` | 20 s, once | `src/home-page/film/pace.js`: which time belongs to a second of the way that goes on by itself, from the timetable in `film/pace.mjs` and both shapes of the machine |
| `times` | 1 min | `film/times-FORM.json`: when a picture is taken. They are closer where the camera goes around the machine, so that nearly nothing is hidden in both of two pictures that follow each other, where a light comes and goes, and where the large wheel runs (`film/choose.mjs`). |
| `pictures` | 2 h | `film/FORM/`, 592 pictures for a wide window and 696 for a tall one, of 3840 x 1920 for a wide window, without the lights that fly. A pixel gets more light paths where the ruby is large and the picture rests (`FORMS`). It goes on where it stopped. |
| `sharp` | 20 to 40 min | `film/FORM-sharp/`, some with more light paths, for `panel-*` and `signs` |
| `check` | 1 min | nothing. It removes pictures that are not whole: run the two steps before it again. |
| `first` | 1 min | `film/FORM-first/`, the first pictures with the ruby of the photograph, until the camera moves |
| `runs` | 5 min | the pictures as files of the page, six in each, and the index of all files |
| `stills` | 5 min | `panel-*` |
| `signs` | a few seconds | a small picture of each part of the way, all in one file |
| `paints` | 5 min, once | the tables that turn the colors of the first paint into those of the other two |
| `compare` | 5 min | `film/compare-FORM.jpg`: what the page draws at moments of which it has no picture, above one of Blender for each. Look at it after a change of `src/home-page/film/screen.js`, `machine.js` or the lights. |

The files of `runs` are not committed here, because a clone would have every
version of them: the host that `site/src/home-page/film/reel/source.json` names
serves them. To publish new ones: build the site, and put them into a checkout of
what that host serves with `node site/scripts/pictures.mjs --into DIR`, which also
writes their list there and its SHA-256 into `source.json`. Commit and push them
there, and then commit `source.json` here with the indexes, `pc.json` and
`phone.json`. `npm run check` fails while the list does not have all files of the
build, and `npm run build` in a new checkout while the host does not serve them.

| To change | Look in |
|---|---|
| what happens when, and the two cameras | `film/timeline.py` |
| what a second of the way that goes on by itself shows | `PLAY` in `film/pace.mjs` |
| the parts that move: the hub, the outlets, the meter, the lines of Ruby | `film/rig.py` |
| the disc with the tools at the back, and its plugs | `film/magazine.py` |
| shapes, paints and lights that they share | `film/kit.py` |
| from light to color, blur, glow | `film/shoot.py` |
| the shape for the browser, and the lights that it draws | `film/machine.py` |
| the moments for `sharp` | `RESTS` in `film/times.py` |
| sizes, qualities, the moments of `panel-*` | `film/make.mjs` |

The lines of Ruby on the machine are those of `RUBY` in
`src/home-page/text.mjs`, and a test runs them.

To judge a change, take a few small pictures: a list of times as JSON, and
`blender -b --factory-startup -P site/art/film/pictures.py -- pc 640 320 10
TIMES.json FOLDER`, with `WORK_DIR` set. `without-lights` behind that leaves out what the page draws.

## The samples of the paints

`node site/art/samples/make.mjs` takes a minute. The picture has three pixels
for a CSS pixel and 40 px around the samples, which stand 52 px apart
(`.schemes i` in `home.css`).

## How to find out what a frame costs

Start on the device that is late. A total says how much went wrong, not why.
Then find the second, the work in that frame, and the places that need it.
Keep the picture while taking work away.

The tool is `site/scripts/home-lab.mjs`. It uses the Playwright in `site/`,
Chrome or Chromium with a graphics processor, and the same server for a built
`dist/` as the checks. It needs no Blender, Python or image package.
From the repository root, with Node at `site/.node-version`:

```sh
cd site
npm ci --ignore-scripts
npm run build
cd ..
node site/scripts/home-lab.mjs --help
```

With fnm, the build is `fnm exec --using=22.24.0 npm run build` in `site/`.
Chrome is the default. For Chromium, run `npx playwright install chromium`
in `site/`, then add `--channel chromium`. Exit 77 means that the browser,
graphics processor or timer is missing. It is no measurement.
The tool leaves the page's files alone. Its output is JSON lines. But for `files`,
`first` and `trace`, it draws the pixels that the page draws at rest, up to 9.5 million:
`ease.js`, which takes some away on a device that is late for long, is off in it.
`#measure` on the device says how often that happens.
Save the commands, build commits, browser version, window and results together.
Pictures and long reports go to the next free folder of
`site/build-screenshots/home-lab/`, or to the empty one of `--out`.

### Start with the late second

Open <https://ngx.mruby.org/#measure> on the device, then touch the screen once.
All files come before the run. Leave it alone for its three runs: the later
ones are on a warm device. Each sign stands for a second: `.` is no late
frame, a digit is that many, and `+` is ten or more. Look at the first late
second. `work a→b` is the median work of a frame in the first and second
halves of a run. The longest frames name their second, film time and number
of new pictures. Work in one frame can make the following frame late.

Twice a guess from totals was wrong: the question to the graphics processor
in [#1144](https://github.com/matsumotory/ngx_mruby/pull/1144), and the number
of pixels in [#1145](https://github.com/matsumotory/ngx_mruby/pull/1145).
The line of seconds showed where to look. The pixels changed after the first
late frames, not before them. Keep that line beside every comparison.

```sh
node site/scripts/home-lab.mjs seconds --window phone
node site/scripts/home-lab.mjs seconds --window phone --held 40
```

`second` is elapsed time from the start, beginning at zero. `time` is film
time, from 0 to 120. Each row has the most lights (`uCount`, with `uDirect`
for those that are not reflections), the new pictures, the most in one frame, the
frames that had to do without their picture (`without`), DOM changes and
animations that start. At the first late second, eight lights
can arrive at once. `--held` holds decoder output for that many ms, then gives
it in bursts, as a phone does. It is a simulation, not a phone measurement.
These counters add work; use `pace` for frame gaps.

### Ask which work takes the time

```sh
node site/scripts/home-lab.mjs cost --window phone --at 65.4:0.02
node site/scripts/home-lab.mjs cost --at 65.4:0.02 --without 'lights=uCount\s*>\s*0=>false'
node site/scripts/home-lab.mjs cost --dist before/dist --other after/dist
```

`T:MOVED` is film time and how far it moved in the preceding frame.
It times a draw at rest, a draw in motion, one new picture (`take` and `chart`),
and the new picture and the draw together (`both`), and gives the lower quarter
of the samples, the median and the 95th percentile, in ms. Look at `both`:
frames are late where a picture comes, not where one is only drawn.

Two runs differ by a few per cent. If they do not agree, something else uses the
processor. It took four tries to get there, and each of these made the
numbers wrong:

- Several draws in one query look too cheap: the processor drops what a later
  one hides. So there is one in a query, and the next waits for its result.
- A processor with little to do slows down, and everything looks dearer. So it
  does the same work three times before each sample.
- What still runs from before is counted as well, 3.1 ms as 11.2. So the tool
  waits until that is done. `finish()` does not wait in Chrome, reading
  one pixel does.
- The timer (`EXT_disjoint_timer_query_webgl2`) loses a part of work that goes
  from one texture to the next. So the clock takes `both`, over six in a row.

For #1146, on one computer, at 65.4 in the window of a phone: 3.1 ms before and 1.9
after for the draw, 4.3 and 3.1 for `both`. The share counts and not the
time: a phone needs several times as long.

`--without` changes only the shader sent to the browser. Repeat it for separate
variants; join replacements within one variant with `;;`. Patterns match the
built GLSL. An unmatched pattern fails, and so do two builds that draw other
pictures at a moment.

Measure every shader change. Changing a loop limit from the uniform to
`min()` made a shader three times slower. Less code need not cost less.
Safari has no GPU timer. Compare in Chrome on a processor of the same family,
then prove the change on the device with `#measure`.

### Paint the places

```sh
node site/scripts/home-lab.mjs where 'edge=bright<=0.0\)\{=>bright<=0.0){labMark=true;' --at 65.4:0.02
```

Set `labMark=true` where the chosen path runs in the final picture shader.
The tool paints it magenta, even on an early return. The rest is unmarked.
It writes a PNG and the share of window pixels and of touched groups of
8 x 4 pixels, including partial groups at the edges. These groups show how
widely the work is spread; they are not a claim about the processor's layout.
Use `cost` for the other shader passes. Painting the places showed that the
dark beyond the edge of a picture took up to half of a frame.

### Keep the picture

Make work lighter where one cannot see it. Do not do it by fewer screen pixels
or smaller pictures. A phone and a computer each get their best picture.
Build both revisions in separate checkouts, then compare their `dist/` trees:

```sh
node site/scripts/home-lab.mjs same --window phone --dist before/dist --other after/dist --out site/build-screenshots/same-phone
node site/scripts/home-lab.mjs same --window pc --dist before/dist --other after/dist --out site/build-screenshots/same-pc
```

The default moments cover rests, motion and the busy scenes. `--at` selects
others. Fewer pictures are another picture, too: with every other one at the fastest
places, those left out come back with 28 to 34 dB. Both builds must supply the same picture times, blend, crop and sizes;
otherwise the tool stops. It compares the RGB of the pixels drawn: PSNR in dB,
mean absolute channel difference on 0 to 255, the share of changed pixels,
and the share whose mean difference exceeds 8. Identical pictures give
`Infinity` dB. Keep 39 dB or more, and look at the worst places even then.
Each moment has before, after and side-by-side crops around its worst tile.
`worst.png` is the worst of the moments; `same.json` names it and its position.

The canvas has alpha. A raw PNG can show bright lines at a dark edge that
nobody sees on the page. `same` puts it over the stage's background before
comparing. Also look at the page: this compares the film, not its words or cards.

### Check the pace and the first visit

```sh
node site/scripts/home-lab.mjs pace --free --window pc --rate 120
node site/scripts/home-lab.mjs pace --screen --rate 120
node site/scripts/home-lab.mjs files https://ngx.mruby.org/ --line 100:30
node site/scripts/home-lab.mjs first https://ngx.mruby.org/ja/ --window 1536x730@1 --line 50:30 --without-face 'Hiragino Sans'
```

`pace` runs the whole way, 40 seconds of the timetable. A slow device can
take longer. Each second has median and 95th-percentile frame gaps.
Free mode removes the frame limit and counts gaps above the chosen budget.
A normal headless browser has 60 frames a second; a screen can have 120.
Use `--screen` on a visible, unobscured window before saying nothing is late.
It counts gaps longer than one and a half periods. Without `--rate` it uses
the observed median period; record the actual screen rate too, since uniformly
late frames can make that estimate too low. Keep other GPU work stopped.

`files` opens fresh phone and computer contexts, or just `--window`.
The line is Mbit/s and latency in ms, for `first` as well: a server on the same
computer is too fast to show what comes late. `files` says how many files came in which
size, how many were still on their way when the first screen opened, and which
came last. The report beside it has all of them. Check whether everyone gets the
largest pictures. One file counted while seven are nearly there can make a fast line
look slow.
`first` captures compositor frames before navigation, through three seconds
after loading opens. It says which of them differ most from the one before, and
whether a word of the first screen changed its place or size after the first
paint (`wordsAfterFirstPaint`): none should. `first.json` has all of it. The
captures are samples of what was displayed, not every frame.

What a reader sees and you do not comes from what their system has or lacks. The title
grew a little when the page was loaded, on some computers and in Japanese only. A system
with Hiragino Sans, whose scrollbars lie over the page, never shows that. There were two
reasons:

- A system without Hiragino Sans got the letters from a file, after the first paint, 2 %
  larger than those before. A photograph of such a screen says so: its letters are those of
  Noto Sans JP. `--without-face` takes a face out of the page.
- Most scrollbars take their place from the page. The rule that kept that place was there
  only while the page waited. When it went, `100vw` grew by 15 px, and the title, which has
  its size from it, by half a pixel. A browser without a window hides its scrollbar, so that no
  check could see it. `first` shows one.

So ask for a picture of the screen, and look at the letters, the scrollbar and the pixels
first. Take what is said word for word: that it was in Japanese only, and that the letters
themselves got larger, each names its reason. And a fault is gone when it was there
before the change and is not after it, in the same conditions, on the published page too.

### Look at it on a phone and a tablet

Every check and two reviews had passed when a page that was turned came back at
another scene. Only Safari on a phone does that. So touch the page there before
it is published, whenever what a finger does has changed. A simulator will do
for that. It says nothing about times: it runs on the processor of the computer.

```sh
cd site && npm run preview                       # http://localhost:4321/
xcrun simctl list devices available
xcrun simctl boot 'iPhone 17 Pro'
xcrun simctl openurl booted http://localhost:4321/ja/
xcrun simctl io booted recordVideo opening.mov   # Ctrl-C ends it
```

On a phone, go this way: the first screen, the run, a turn to landscape in the
middle of it, the turn back, the copy of an ask, a card and then "back" of the
browser, the last scene, the field in which one writes. On a tablet, in portrait
and in landscape, send the page on with one swipe, and look at it where it stops.

| What Safari does | What the page does about it |
|---|---|
| When the device turns, it scrolls to a place of its own before `resize`, and once more some 300 ms later. | It stays at its scene. The checks do the second of the two to it (`turnTo` in `scripts/lib/home-film.mjs`). |
| Its bars come and go with a swipe, and `resize` comes each time. | It takes its height from an element of `100lvh` and not from `innerHeight`, and does not scroll then: that would pull it back under the finger. |
| In portrait, the window of a tablet of 13 inches is 0.82 as wide as it is high with the bars, and 0.78 without them. | No border between two forms of the page lies between the two. |
| It lets a page keep the screen on only after a touch. | `#measure` begins with one. |
| It can give the window its size late, as where another app opens the page: after the photograph has been chosen, and before the script listens. | The script looks once more when it starts (`fitPhotograph` in `page.js`), and a check does the same to it. |

To find out what Safari does, let it tell. `trace` serves the built site with a script
in it that says each event in the terminal, with its time, `scrollY`, the window and
the film time. `byPage` marks an event that a script of the page has made. Open the
address that it prints on the simulator. One turn of the device then shows the order.

```sh
node site/scripts/home-lab.mjs trace
```

Record the opening as well, and look at it every 0.2 s from the first paint on. A dark
photograph and a faint title for two seconds looked like a slow page, and the checks
began too late to see them. Nothing on the first screen waits for an effect.

Frames that come in time can look as if they stutter, too. Where the next picture is
not there yet, the last one has to do, and then the page jumps. `#gauge` counts these
apart from the late frames, on the device, while one scrolls, and `seconds` as
`without`. Larger pictures and more of them make it worse, because a device takes
longer to take them apart. Compare before and after, with `--held 40` as well.

### Check and publish a small change

In `site/`, run `npm run build`, `npm test`, `npm run check` and
`npm run check:design`. Then run the affected looks of
`node scripts/check-home-film.mjs --only WORD` and
`node scripts/check-home-interaction.mjs --only WORD`; choose a word in the
look's name. When a finger's action changes, look in phone Safari or its
simulator too. The lab diagnoses a cost; it replaces none of these checks.

Publish one small change at a time, under [The site](../../AGENTS.md#the-site).
For home-only changes, the full `npm run check:home` and independent review
follow on the merge commit. `SITE_CI_SINCE` can name the commit before several
such changes; record the checks on the last one. Fix a finding in the next
change, or revert. Shared files need `npm run check:ci` before merge.
Record the commits, device results and checks in the body of the pull request.
[`docs/HANDOFF.md`](../../docs/HANDOFF.md) changes only when an item of its
queue or the work in progress does. No total alone closes the work.

| In `src/home-page/film/` | Work in a frame |
|---|---|
| `player.js`, `tick` | Advance time, seek pictures, draw, and change the words. |
| `reel.js`, `put` / `finish` | Give new colors and then their map to the processor. Spread them over frames. |
| `reel.js`, `LENT` | Keep decoded pictures open until the processor has had time to read them. |
| `screen.js`, `take` | Upload a picture and separate its light and color. |
| `screen.js`, `chart` | Draw its depth map and find what lies around each point. |
| `screen.js`, `show` | Draw the machine between two pictures, with movement and lights. |
| `screen.js`, `GLOW` | Draw the lights' glow in fewer points, before the final draw. |
| `ease.js` | Reduce work only after sustained lateness; restore pixels at rest. |

The whole frame has 16.7 ms at 60 frames a second, and 8.3 ms at 120.
The browser and the page share that time with the processor.

### Design a part anew

Look first at the reference for the [site's own parts](../DESIGN.md#the-asks-of-the-home-page), including its linked handover row.
Lay out the card or button before writing its words.
Use one row whose outer edges stand on the edges of the text.
Let a secondary sign open in place, with no new row below it.
Take before and after pictures at 1512 x 860 and 402 x 690.
Look at the open, closed, copied and returned states, with keyboard and touch.
Run `node site/scripts/check-home-interaction.mjs --only WORD` for the changed part.
Follow [site design acceptance](../DESIGN.md#site-design-acceptance) for the rules and review.

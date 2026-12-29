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

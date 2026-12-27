# The pictures of the home page

The programs in this folder make the pictures of
[`src/home-page/stills/`](../src/home-page/stills/). The build and the
checks of the site do not run them: the pictures are committed. Run them when
the engine, a paint, a lamp or the cover changes.

| Folder | Makes | With |
|---|---|---|
| `engine/` | the photographs of the first act: `see-*`, `dark-*`, `gem0-*`, `gem1-*`, `beam0-*`, `seed-dark-*`, `source.json` | Blender |
| `scenes/` | the finished pictures of the second act: `decide-*`, `seed-scene-*` | Chromium |
| `cover/` | the cover of the third act, the gold frame on it and a silver plate for data: `hand-*`, `plate-*` | Blender |
| `controls/` | the ruby as a button and a lamp, and the glass tube in which one writes: `jewel-*`, `tube.*` | Blender |

The first two take their shapes, paints and cameras from the modules that
draw the page. So a change of `src/home-page/engine/` needs new photographs:
`check-home.mjs` compares the mark of the engine with the one in
`source.json`.

## What you need

- Node.js at the version of `site/.node-version`, and in `site/`
  `npm ci --ignore-scripts` and `npx playwright install chromium`.
- Blender 5.3. The committed pictures were made with 5.3.1.
- A graphics processor that Cycles can use. On a slower one, raise `seconds`
  in `engine/make.mjs`, or the photographs get more noise.

| Variable | What it is | Default |
|---|---|---|
| `BLENDER` | the program file of Blender | `blender` on `PATH`, then its usual place on macOS |
| `WORK_DIR` | what one step leaves for the next one, up to 3 GB. It can be deleted afterwards. | `site/art/work` |
| `STILLS_DIR` | where the finished pictures go | `site/src/home-page/stills` |

Set `STILLS_DIR` to another folder to compare new pictures with the committed
ones first. Cycles does not give the same bits twice on a graphics processor,
so new files differ from the old ones by a few bytes.

## Everything

From the root of the repository, in about an hour:

```sh
node site/art/engine/make.mjs
node site/art/scenes/make.mjs
node site/art/cover/make.mjs
node site/art/controls/make.mjs
```

The last two take the colors of their paints from the `export` step of the
engine, which therefore runs before them.

## The engine

| Command | Time | Writes |
|---|---|---|
| `make.mjs export` | 3 s | shapes, paints, decals, lights and cameras for Blender |
| `make.mjs render [VIEW] [PAINT]` | 6 min each | `VIEW-PAINT.front.exr`, `.rear.exr` and `.ruby.exr`: the light of each lamp on its own |
| `make.mjs finish [VIEW] [PAINT]` | 25 s each | `VIEW-PAINT.STATE.f32`: finished, still in the size of the render |
| `make.mjs encode [VIEW] [PAINT]` | 1 min each | the files of the page. `source.json` only when VIEW and PAINT are left out. |
| `make.mjs draft see-pc midnight` | 30 s | `draft/see-pc-midnight.png`, small and quick, to judge a change |

VIEW is `see-pc` or `see-phone`, and PAINT `midnight`, `gunmetal` or `candy`.

| To change | Look in |
|---|---|
| shapes, decals, paints, the camera | `src/home-page/engine/` |
| lamps, floor, ruby, blur | `engine/blender/look.py`. The large lamps are also in `src/home-page/engine/studio.js`. |
| how a paint is built, and its numbers in a photograph | `lib/materials.py` |
| which lights are on, the red light, from light to color | `engine/finish.mjs` |
| the size of the renders | `engine/views.mjs` |
| widths, qualities, the parts cut out of a photograph | `engine/encode.mjs` |

`home.css` has the places of the parts as well (`.ruby-off`, `.ruby-glow`,
`.beam-off`). `encode` prints the one of `.ruby-glow`.

## The scenes

`make.mjs draw` writes PNG files into `WORK_DIR`, and `make.mjs encode` the
files of the page. Together they take a minute.

## The cover and its plates

| Command | Time | Writes |
|---|---|---|
| `make.mjs render [FORM]` | 2 to 4 min each | `cover/FORM.exr`: the light, a layer for each group of lamps |
| `make.mjs grade [FORM]` | 20 s each | `cover/FORM-LAYER.png`: `base`, `strip`, `face` and `beam`, which the page adds up, and `full`, all in one |
| `make.mjs encode [FORM]` | 2 to 3 min each | `hand-FORM-LAYER-WIDTH.avif`, and one width as WebP |
| `make.mjs frames [KIND]` | 1 min each | `plate-KIND.avif` and `.webp` |

FORM is `pc`, `phone` or `bare` (without the name, for the windows that would
cut it), and KIND `gold` or `data`.

| To change | Look in |
|---|---|
| samples, widths, kilobytes | `FORMS` in `cover/make.mjs` |
| the size of a picture, the camera, the measures of the cover | `WIDE` and `TALL` in `cover/view.py` |
| the name, paints, bolts, pipes | `cover/scene.py` |
| the lamps | `cover/lights.py` |
| the tones, the red light, the shadow on the act before | `cover/grade.py` |
| the frame, the silver plate, and their shadows | `cover/frame.py`, and `SHADOWS` in `cover/encode.mjs` |

A plate is a `border-image`: `216 fill / 72px / 32px`, or the same in a smaller
size. `plate-data` also needs `stretch round`: its fine lines go from left to
right, so the page stretches them only in that direction, and repeats them from
top to bottom.

## The jewel and the tube

`make.mjs jewel` and `make.mjs tube` take a minute each, and without a name
both are made. A picture has three pixels for a CSS pixel.

| Files | Measures in px |
|---|---|
| `jewel-on.*`, `jewel-off.*` | 64 x 64, with the ring of 56 in its middle. Only the light in the stone differs, and what the ring shows of it. |
| `tube.*` | 160 x 64, with 4 for the shadow above and below. As a `border-image`, `0 120 fill / 0 40px`. The jewel lies on its right end, with its middle 28 from the end. |

| To change | Look in |
|---|---|
| the shape and the glass of the stone | `src/home-page/engine/ruby.js`, `engine/blender/look.py` and `stone_material()` in `engine/blender/scene.py` |
| the ring, which facets shine, how bright on and off are | `controls/jewel.py` |
| the fittings, the glass, its white lines | `controls/tube.py` |
| samples, qualities | `controls/make.mjs` |

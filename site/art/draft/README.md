# Draft: the home page with a few pictures

The home page moves by about 1,400 pictures, a dozen and more a second. On a computer they are 1792 x 896, so that a screen
of 3840 x 2160 shows them 2.4 times as large as they are, and where a scene rests there are only 2 to 9 of them a second.
Beside the first photograph (4608 x 2304) this looks blurred, and at the rests like dropped frames.

This draft keeps the world, the words and the order of the scenes, and changes how they move: 19 pictures with the pixels
of the screen, and everything that moves is drawn by the browser for every frame.

- **A shot** is one picture, and the page goes slowly towards it with the scroll position, with a small shift between what
  is near and what is far (`*.depth.webp`).
- **Another place** comes as a fade of 0.76 seconds. **Another state of the same place** has the same camera, and light goes
  over the machine from the ruby, the red ring or the plug (1.05 seconds). A change takes its own time, so nobody rests in
  the middle of one.
- `way.js` has the table of the shots (`SHOTS`), the shader and the player. Nothing else is needed: no video decoder, no
  index and no host for many files.

## Look at it

From `site/`, after `npm ci --ignore-scripts`:

```sh
node art/draft/files.mjs          # copies the first screen and the tall pictures of the page into img/
node art/draft/view.mjs serve     # http://127.0.0.1:4322/ ; the button at the lower right lets it go by itself
node art/draft/view.mjs shot out.jpg 1440 900 2 enter route-4 budget-5 tools-2 hand
node art/draft/view.mjs frames 1440 900 2
```

`frames` gave 3,052 frames in 52 seconds, none later than 17 ms, at 2880 x 1800 on a graphics processor with nothing else to
do. All pictures of a window have about 4 MB (the page now: 16 MB on a computer, 27 MB on a phone).

## Make the pictures

`img/pc-*.avif` are 4320 x 2160 and come from [`film/shots.json`](../film/shots.json), which names for each the state of the
machine and the camera (times of `film/timeline.py`). [The guide of `art/`](../README.md) says what Blender needs.

```sh
node art/engine/make.mjs export   # once, 3 s
node art/film/make.mjs shots pc   # 85 s each; goes on where it stopped
node art/film/make.mjs depth pc   # 2 minutes
node art/draft/files.mjs
```

The tall pictures of a phone are still those at which the page rests, with a camera of their own for each: two states of a
scene show a double image while one goes over into the other. `make.mjs shots phone` and `depth phone` make the right ones
(1536 x 3072, about 70 s each); they have not been made yet.

## Open

1. **Which way.** Decided on 2026-12-29: the motion stays and gets the pixels and the frames of the screen first
   ([`between/`](../between/README.md)); what is not needed goes afterwards, and a rest of this draft may take its place. Before
   that, the choice was (a) this draft, or (b) the motion of the page as it is, with larger pictures. For (b), the 235
   pictures from time 0 to 28.49 were encoded again: 

   | Pictures | As many as now (24 a second, 2 to 9 at the rests) | About 60 a second, also at the rests (estimate) |
   |---|---|---|
   | 1792 x 896, now | 14 MB | |
   | 2560 x 1280 | 21 MB | 38 MB |
   | 3840 x 1920 | 37 MB | 68 MB |

   They are H.265 with the loss of the page (30) and a whole picture every twelve. The first column is what that part of the
   way weighs, times what the rest of it weighs now. The second one goes on from what half as many pictures weigh (0.63 of
   it). A picture of 2560 x 1280 takes about 10 seconds to render: 4 hours for the first column, 10 for the second.
2. For (a): the page itself. `src/home-page/film/` keeps its timetable (`plan.js`), its words and its buttons; the shots take
   the place of `reel.js`, `line.js`, `screen.js`, `host.js`, `reel/`, `rests/` and `signs/`, and of their checks. The other two
   paints need pictures of their own, or the tables of `film/paints/` in the shader.
3. For both: the first photograph counts late as the largest paint on a phone in Chrome (2.3 to 4.2 seconds, while it is
   there after 0.9), because `see-short` with the class `lit` is what is counted.

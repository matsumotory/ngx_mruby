# Between two pictures: the way around the engine at every frame of a screen

**What it is for.** The home page is to be as sharp as its first photograph while it moves, and as smooth as the screen can
be, on a computer and on a phone. The order of the work: first make it so, whatever it weighs; then look at the whole and
leave out the motion that is not needed; then make it lighter.

**What was wrong.** The page lays two pictures over each other and moves each as one plane. What is nearer or farther than
that plane jumps with every new picture, 23 times a second. That is what looks like dropped frames, and more so with small
pictures.

**What this does.** `motion.py` writes down for each picture where every point of it is in the next picture and in the one
before, from the real motion of each part of the machine and of the camera. `between.js` (WebGL 2) takes both pictures to
the place of the moment, and shows the nearer one of two points. So a frame can be made for any time.

## How good it is

Mean difference to a picture that Blender made for that very time, of 255, in pictures of 3840 x 1920:

| Pictures | One laid over the other | This |
|---|---|---|
| all of them (about 23 a second) | 9.1 and 5.1 | 1.5 and 1.2 (times 7.40 and 12.49) |
| every third one | | 3.6 on average; the look is the same, but reflections go from one state to the other |

A light that passes the camera, or that goes on or off, needs a picture of its own: 11.38 has a difference of 12 with
every third picture.

## Make it

From `site/`, with Blender as [the guide of `art/`](../README.md) says. `WORK_DIR` is `art/work` if it is not set.

```sh
node art/engine/make.mjs export                        # once
node art/film/make.mjs times pc                        # the times of the pictures
node art/film/make.mjs pictures pc                     # see "Sizes"
node art/film/make.mjs motion pc                       # 1.3 s a picture
node art/between/frames.mjs make pc 0 10.3             # frames of a sixtieth of a second, about 0.4 s each
node art/between/frames.mjs check pc 3 out.jpg         # after `motion pc 3`: how good every third picture is
```

**Sizes.** The pictures for this are 3840 x 1920 for `pc` (15 s each with 6 light paths; `FORMS.pc.size` in `make.mjs` is
1792 x 896 for the page of today) and 1536 x 3072 for `phone` (11 s each). With 6 paths and the denoiser they look like
those with 24. One of 1,369 has to go: at 16.05 on a computer, the light of a request passes right before the camera and
covers a third of the picture for one frame.

## What comes next

1. The whole way in both forms as a film of 60 frames a second, to look at and to decide which motion goes.
2. The page itself. The maps of `motion.py` are too large to load (a megabyte and more each). Instead, the browser can get
   the machine itself, with few triangles and without its paint, and where its parts are at each picture: about 1 MB. It
   draws the parts at the time of the frame, looks up each point in the two pictures (the nearest one before and after),
   leaves out what another part hides there, and mixes the two. That also gives clean edges, and works for 120 frames a
   second and for a reader who scrolls in either direction.
3. As few pictures as keep the look: a third of today's 1,369, and more only where the light changes.

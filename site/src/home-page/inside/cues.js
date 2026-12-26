// The timetable of the second act, in which the reader scrolls through the
// inside of the engine. Everything in it follows from how far they have come,
// so the way back up shows the same pictures as the way down.
//
// Its unit is the height of the window on a computer: at 1.5 the reader has
// scrolled one and a half windows. `p` is the same as a share of the act, 0
// to 1. On a phone the act is shorter, and its parts have the same p.
//
// The page needs CUES before the drawn part is there, so this file imports
// nothing. scenes.js and camera.js take their times from here.

export const LENGTH = 3.0;
const LENGTH_TALL = 2.6;

// ---- What happens ----
//
// A request has three times: it comes in at the entry, it reaches the ruby,
// and the ruby decides about it. It comes fast, stops in the ruby for a
// moment, and goes on to its destination or is refused.

/** The view rises until it looks down on the machine. */
export const TILT = [0, 0.120];
/** It goes over to the second and to the third scene, while no request is on its way. */
export const PANS = [[0.815, 1.158], [2.001, 2.344]];

/** 1. Requests for three models. `offered`: light falls on both destinations, and model-c is at neither. */
export const MODELS = {
  a: [0.110, 0.170, 0.208], b: [0.230, 0.290, 0.328], c: [0.350, 0.410, 0.466], offered: [0.427, 0.456],
};
/**
 * 2. Two requests of the key `trial`. For both the ruby reads the gauge. The
 * answer to the first one comes back as tokens, `gap` after each other, and
 * each is on its way for `way`. When the last one is through, the ring turns
 * by one tooth and moves the hand of the gauge to the limit.
 */
export const BUDGET = {
  first: [1.158, 1.218, 1.262], second: [1.528, 1.588, 1.650], reads: [[1.222, 1.260], [1.592, 1.644]],
  answer: { start: 1.328, tokens: 7, gap: 0.007, way: 0.080 }, counted: [1.456, 1.516],
};
/** 3. Two calls of tools. For the second one the ruby goes through the list. The red line ends the act. */
export const TOOLS = {
  search: [2.344, 2.404, 2.446], write: [2.468, 2.528, 2.606], reads: [2.534, 2.602], line: [2.956, 2.996],
};

/** When the ruby refuses, once in each scene */
export const REFUSALS = [MODELS.c, BUDGET.second, TOOLS.write].map((request) => request[2]);
/** Then the flap with the status falls, and swings for a moment. */
export const FALLS = REFUSALS.map((refused) => [refused + 0.004, refused + 0.082]);
/** It folds up again. */
export const FOLDS = [[0.805, 0.852], [1.989, 2.036], [2.945, 2.984]];

// ---- What the page needs ----

const share = (time) => +(time / LENGTH).toFixed(5);

/**
 * How fast p goes with the scroll position, as [p at the end of a part, its
 * length in windows] for an act of `length` windows that are `height` pixels
 * high. From the fall of a flap until it folds up, the reader scrolls 300
 * pixels, enough to read its status. The first and the last part have lengths
 * of their own, and all others go at one pace.
 */
function plan(length, height, first, last) {
  const reading = 300 / height, parts = [];
  const down = FALLS.reduce((sum, [falls], i) => sum + FOLDS[i][0] - falls, 0);
  const pace = (length - 3 * reading - first - last) / (FOLDS[2][0] - TILT[1] - down);
  const part = (end, windows) => parts.push([share(end), +windows.toFixed(5)]);
  let time = TILT[1];
  part(time, first);
  FALLS.forEach(([falls], i) => {
    part(falls, (falls - time) * pace);
    time = FOLDS[i][0];
    part(time, reading);
  });
  part(LENGTH, last);
  return parts;
}

const decision = (request, passes) => [share(request[2]), passes];

/** For the page, all times as p */
export const CUES = {
  end: 1,
  plan: { wide: plan(LENGTH, 900, 0.12, 0.09), tall: plan(LENGTH_TALL, 874, 0.16, 0.10) },
  pan1: PANS[0].map(share),
  pan2: PANS[1].map(share),
  // One picture of each scene for a reader who stops the motion. In each, the flap is down.
  hold: [0.680, 1.870, 2.820].map(share),
  // When the ruby decides in each scene, and whether the request passes
  decide: [
    [decision(MODELS.a, true), decision(MODELS.b, true), decision(MODELS.c, false)],
    [decision(BUDGET.first, true), decision(BUDGET.second, false)],
    [decision(TOOLS.search, true), decision(TOOLS.write, false)],
  ],
};

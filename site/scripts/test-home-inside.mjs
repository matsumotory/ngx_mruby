// The inside of the engine of the home page (src/home-page/inside/), as far
// as it can be tested without a graphics processor: the timetable, what
// happens at each place of the scroll, the camera, the solid shape, the
// words, and what the shaders get.
//
//   node scripts/test-home-inside.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  anything, canvasOf, isClosed, looksOutwards, near, seen, solid, standIn,
} from './lib/home-machine.mjs';
import { readWoff2 } from './lib/woff2.mjs';

const folder = new URL('../src/home-page/', import.meta.url);
const read = (name) => import(new URL(name, folder));
const { M4, TAU, VERTEX, plate, polygon } = await read('engine/mesh.js');
const { ENAMEL, MATERIAL, SCHEMES, insidePalette } = await read('engine/paint.js');
const { addRuby, facets } = await read('engine/ruby.js');
const { HEIGHT, RUBY, insideCamera } = await read('inside/camera.js');
const { BUDGET, CUES, FALLS, FOLDS, LENGTH, MODELS, PANS, REFUSALS, TILT, TOOLS } = await read('inside/cues.js');
const { lightsAt } = await read('inside/lights.js');
const { HINGE_Z, PART, PLACES, SURFACE, TEETH, flapHeight } = await read('inside/places.js');
const { momentAt, partsAt } = await read('inside/scenes.js');
const { buildSet } = await read('inside/set.js');
const { LIGHTS, SHADERS } = await read('inside/shaders.js');
const { CELLS, NAMES, SHEET, drawSheet } = await read('inside/sheet.js');
const { refine } = await read('inside/solids.js');
const { loadInside } = await read('inside/stage.js');
const { wordsAt } = await read('inside/words.js');

const LAYOUTS = ['wide', 'tall'], AX = 0.61;
// Two computers and two phones. (AX, ay) is where the page has the ruby at the start.
const PICTURES = [
  { layout: 'wide', width: 1440, height: 900, ay: 0.45 }, { layout: 'wide', width: 1920, height: 1080, ay: 0.45 },
  { layout: 'tall', width: 402, height: 874, ay: 0.36 }, { layout: 'tall', width: 390, height: 664, ay: 0.36 },
];
const stateOf = ({ layout, width, height, ay }, p) => ({ p, layout, ax: AX, ay, aspect: width / height });
const boxOf = (points) => {
  const [xs, ys] = [0, 1].map((k) => points.map((point) => point[k]));
  return [Math.min(...xs), Math.min(...ys), Math.max(...xs), Math.max(...ys)];
};
const isInside = (a, b) => a[0] >= b[0] && a[1] >= b[1] && a[2] <= b[2] && a[3] <= b[3];
const overlap = (a, b) => a[0] < b[2] && b[0] < a[2] && a[1] < b[3] && b[1] < a[3];

// ---- The timetable ----

// The page loads it before the drawn part, so it brings nothing of that with it.
const timetable = fs.readFileSync(new URL('inside/cues.js', folder), 'utf8');
assert.doesNotMatch(timetable, /^\s*import\b|^\s*export\b.*\bfrom\b/m, 'cues.js loads another module');

// One thing after the other
const request = (name, [comes, arrives, decided], during = []) => [
  [`${name} comes in`, comes], [`${name} reaches the ruby`, arrives], ...during,
  [`the ruby decides about ${name}`, decided],
];
const period = (name, [from, to]) => [[`${name} starts`, from], [`${name} ends`, to]];
const flap = (i) => [...period(`the fall of flap ${i + 1}`, FALLS[i]), [`flap ${i + 1} folds up`, FOLDS[i][0]]];
const pan = (i) => [
  [`the way to scene ${i + 2} starts`, PANS[i][0]], [`flap ${i + 1} is up`, FOLDS[i][1]],
  [`the way to scene ${i + 2} ends`, PANS[i][1]],
];
const { answer } = BUDGET, lastToken = answer.start + (answer.tokens - 1) * answer.gap + answer.way;
const moments = [
  ...request('model-a', MODELS.a), ...request('model-b', MODELS.b),
  ...request('model-c', MODELS.c, period('the light on both destinations', MODELS.offered)),
  ...flap(0), ...pan(0),
  ...request('trial', BUDGET.first, period('the first look at the gauge', BUDGET.reads[0])),
  ['the first token comes', answer.start], ['the last token is through', lastToken],
  ...period('the step of the gauge', BUDGET.counted),
  ...request('trial again', BUDGET.second, period('the second look at the gauge', BUDGET.reads[1])),
  ...flap(1), ...pan(1),
  ...request('search_documents', TOOLS.search),
  ...request('write_note', TOOLS.write, period('the look at the list', TOOLS.reads)),
  ...flap(2), ['the red line starts', TOOLS.line[0]], ['flap 3 is up', FOLDS[2][1]],
  ['the red line is there', TOOLS.line[1]], ['the end', LENGTH],
];
const inOrder = (list) => list.reduce(([before, earlier], [name, time]) => {
  assert.ok(time >= earlier, `${name} at ${time}, but ${before} at ${earlier}`);
  return [name, time];
}, ['the start', 0]);
inOrder(moments);
assert.ok(TILT[1] < MODELS.a[1], 'the view still rises when the first request reaches the ruby');
assert.throws(() => inOrder([moments[4], moments[3]]), /model-b comes in at .*, but model-b reaches/);

// How far the page scrolls for each part
for (const [layout, windows] of [['wide', 3], ['tall', 2.6]]) {
  const plan = CUES.plan[layout], ends = plan.map(([p]) => p), pixels = HEIGHT[layout];
  assert.ok(ends.every((p, i) => p > (ends[i - 1] ?? 0)), `${layout}: the parts end at ${ends}`);
  assert.equal(ends.at(-1), CUES.end);
  near(plan.reduce((sum, [, length]) => sum + length, 0), windows, 1e-4, `${layout}: the length of the act`);
  /** The scroll position at `time`, in windows */
  const positionAt = (time) => {
    let from = 0, sum = 0;
    for (const [to, length] of plan) {
      if (time / LENGTH <= to) return sum + length * (time / LENGTH - from) / (to - from);
      [from, sum] = [to, sum + length];
    }
    return sum;
  };
  FALLS.forEach(([falls], i) => {
    const read = (positionAt(FOLDS[i][0]) - positionAt(falls)) * pixels;
    near(read, 300, 0.1, `${layout}: the pixels for which the status of flap ${i + 1} can be read`);
  });
  const paces = [[TILT[1], FALLS[0][0]], [FOLDS[0][0], FALLS[1][0]], [FOLDS[1][0], FALLS[2][0]]]
    .map(([from, to]) => (positionAt(to) - positionAt(from)) / (to - from));
  for (const pace of paces) near(pace, paces[0], 1e-3, `${layout}: the pace between the flaps`);
}

// ---- What happens ----

const PIXELS = LENGTH * 900, pixel = 1 / PIXELS; // the scroll of the act, and one pixel of it as a share
for (const layout of LAYOUTS) {
  const { tubes } = PLACES[layout], at = (time) => momentAt({ p: time / LENGTH, layout });
  CUES.decide.forEach((scene, i) => scene.forEach(([p, passes], k) => {
    // The ruby decides while the request is in it. Then the request runs on in white, or comes back without its light.
    const where = `${layout}, decision ${k + 1} of scene ${i + 1}`;
    assert.deepEqual(momentAt({ p: p - pixel, layout }).requests, [], `${where}: what is outside of the ruby`);
    const [{ tube, way, isLit }, ...others] = at(p * LENGTH + 0.02).requests;
    assert.deepEqual([tube !== 'entry', way, isLit, others], [passes, 1, passes, []], where);
    assert.equal(passes, k < scene.length - 1, `${where}: the ruby refuses the last request of a scene only`);
  }));
  CUES.hold.forEach((p, i) => {
    // For a reader who stops the motion: the flap is down and still, and the refused request is there.
    const { flaps, scenes, requests, names } = momentAt({ p, layout }), where = `${layout}, picture ${i + 1}`;
    const only = [0, 1, 2].map((k) => +(k === i)), name = ['model-c', 'trial', 'write_note'][i];
    assert.deepEqual([flaps, scenes], [only, only], `${where}: the flaps and the scenes`);
    assert.deepEqual(requests.map(({ tube, isLit }) => [tube, isLit]), [['entry', false]], where);
    assert.deepEqual(names.map((own) => [own.name, own.isLit]), [[name, false]], where);
  });

  const act = Array.from({ length: PIXELS + 1 }, (_, i) => momentAt({ p: i * pixel, layout }));
  // On the way back up, everything is where it was.
  for (let i = PIXELS; i >= 0; i -= 7) assert.deepEqual(momentAt({ p: i * pixel, layout }), act[i]);
  let most = 0;
  act.forEach((moment, i) => {
    const where = `${layout}, p ${(i * pixel).toFixed(4)}`, { requests, tokens, names, flaps, time, fire } = moment;
    for (const { tube, at: distance } of [...requests, ...tokens]) {
      const isInTube = distance >= 0.30 - 1e-9 && distance <= tubes[tube].length;
      assert.ok(isInTube, `${where}: something is at ${distance} in the tube ${tube}`);
    }
    for (const { name, opacity } of names) {
      assert.ok(name in NAMES && opacity >= 0 && opacity <= 1, `${where}: the name ${name}, ${opacity}`);
    }
    const isPanning = PANS.some(([from, to]) => time > from && time < to);
    assert.ok(!isPanning || !requests.some(({ isLit }) => isLit), `${where}: a request while the scene changes`);
    assert.ok(flaps.filter((down) => Math.abs(down) > 0.01).length <= 1, `${where}: the flaps are at ${flaps}`);
    // The ruby stays awake from the first request of a scene to its refusal.
    const isAwake = [MODELS.a, BUDGET.first, TOOLS.search]
      .some(([, arrives], k) => time > arrives + 0.010 && time < REFUSALS[k]);
    assert.ok(!isAwake || fire > 0.5, `${where}: the ruby goes dark between two requests`);
    most = Math.max(most, lightsAt(moment, HEIGHT[layout] / 2).lights.length);

    // One pixel of scrolling moves nothing far.
    const before = act[i - 1];
    if (!before) return;
    flaps.forEach((down, k) => near(down, before.flaps[k], 0.15, `${where}: flap ${k + 1}`));
    for (const name of ['hand', 'dial', 'late', 'list', 'others', 'redLine']) {
      near(moment[name], before[name], 0.15, `${where}: ${name}`);
    }
    for (const { tube, way, isLit, at: distance } of requests) {
      const own = before.requests.find((r) => r.tube === tube && r.way === way && r.isLit === isLit);
      if (own) near(distance, own.at, 0.05, `${where}: a request in the tube ${tube}`);
    }
  });
  assert.ok(most > 1 && most <= LIGHTS, `${layout}: ${most} lights at once, and the shaders take ${LIGHTS}`);
  // The hand of the gauge moves once, after the last token.
  assert.equal(at(lastToken).hand, at(0).hand);
  assert.equal(at(BUDGET.counted[1]).hand, at(LENGTH).hand);
  assert.ok(at(LENGTH).hand > at(0).hand + 0.3, `${layout}: the hand of the gauge stays where it is`);
}

// ---- The camera ----

/** From the set to the picture, as stage.js does it */
const viewOf = ({ fov, shift, eye, at }, aspect) =>
  M4.multiply(M4.perspective(fov, aspect, 0.4, 20, ...shift), M4.look(eye, at));
/** The place of a point in the picture, in pixels from its upper left corner */
const project = (view, [x, y, z], { width, height }) => {
  const [a, b] = M4.point(view, [x, y, z]), w = view[3] * x + view[7] * y + view[11] * z + view[15];
  return [(a / w + 1) / 2 * width, (1 - b / w) / 2 * height];
};
for (const picture of PICTURES) {
  const { layout, width, height, ay } = picture, all = [0, 0, width, height], pixels = height / HEIGHT[layout];
  let before = null;
  for (let i = 0; i <= PIXELS; i++) {
    const camera = insideCamera(stateOf(picture, i * pixel));
    if (before) {
      const way = Math.hypot(...camera.eye.map((x, k) => x - before.eye[k]));
      assert.ok(way < 0.06, `${width}x${height}: the camera moves by ${way} at p ${i * pixel}`);
    }
    before = camera;
  }
  for (const p of [0, 0.02, 0.2, 0.35, 0.6, 0.72, 0.94, 1]) {
    // The page lays the two acts over each other with `shift` and `unit`.
    const camera = insideCamera(stateOf(picture, p)), where = `${width}x${height}, p ${p}`, middle = [0, 0, RUBY.z];
    const [x, y] = project(viewOf(camera, width / height), middle, picture);
    near(x, (1 + camera.shift[0]) / 2 * width, 1e-6, `${where}: x of the ruby`);
    near(y, (1 - camera.shift[1]) / 2 * height, 1e-6, `${where}: y of the ruby`);
    const distance = Math.hypot(...camera.eye.map((e, k) => e - middle[k]));
    const unit = height / 2 / Math.tan(camera.fov / 2) / distance;
    near(unit, camera.unit * pixels, 1e-6, `${where}: the pixels of a unit`);
  }
  const start = insideCamera(stateOf(picture, 0)), end = insideCamera(stateOf(picture, 1));
  const straight = [[2 * AX - 1, 1 - 2 * ay], [0, 0]];
  assert.deepEqual([start.shift, start.eye.slice(0, 2)], straight, 'the view at the end of the first act');
  near(end.shift[0], 2 * AX - 1, 1e-12, 'x of the red line, which goes on in the third act');

  // In the pictures for a reader who stops the motion, the flap is there as a
  // whole, and the name of the refused request stands beside it.
  CUES.hold.forEach((p, i) => {
    const state = stateOf(picture, p), moment = momentAt(state), camera = insideCamera(state);
    const view = viewOf(camera, width / height), { flaps } = PLACES[layout], parts = partsAt(state, moment);
    const k = flaps.findIndex(({ scenes }) => scenes.includes(i)), own = flaps[k], first = (PART.flap + k) * 16;
    const matrix = [...parts.matrices.subarray(first, first + 16)];
    const status = boxOf([[-1, 0], [1, 0], [1, 1], [-1, 1]].map(([side, down]) => project(
      view, M4.point(matrix, [own.x + side * own.width / 2, own.y - down * flapHeight(own), HINGE_Z]), picture)));
    // The view is nearly from the front, so that the size of a name is about that of its picture.
    const [label] = wordsAt(moment, camera.unit, width / height).filter(({ kind }) => kind !== undefined);
    const [x, y] = project(view, label.at, picture), [w, h] = [label.width, label.height]
      .map((size) => size * camera.unit * pixels / 2);
    const name = [x - w, y - h, x + w, y + h], where = `${width}x${height}, picture ${i + 1}`;
    assert.ok(isInside(status, all), `${where}: the flap is at ${status.map(Math.round)}`);
    assert.ok(isInside(name, all), `${where}: the name is at ${name.map(Math.round)}`);
    const upper = [status[0], status[1], status[2], status[3] - 4]; // they may touch
    assert.ok(!overlap(name, upper), `${where}: the name covers the flap, ${name.map(Math.round)}`);
    assert.ok(status[2] - status[0] > 110, `${where}: the flap is ${status[2] - status[0]} pixels wide`);
    assert.deepEqual(parts.flap, [own.x, own.y, own.width / 2, flapHeight(own)], `${where}: the shadow of the flap`);
  });
}

// From one window to one that is a little wider, no picture jumps.
for (const [layout, from, to] of [['tall', 0.40, 0.80], ['wide', 0.80, 2.40]]) {
  for (const p of [0, 0.02, ...CUES.hold, 1]) {
    let before = null;
    for (let aspect = from; aspect <= to; aspect += 0.002) {
      const { shift, unit } = insideCamera({ p, layout, ax: AX, ay: 0.4, aspect });
      const label = wordsAt(momentAt({ p, layout }), unit, aspect).find(({ kind }) => kind !== undefined);
      const now = { picture: [shift[0] / 2, shift[1] / 2], name: label ? [Math.log(label.height * unit)] : [] };
      for (const [what, values] of Object.entries(now)) values.forEach((value, k) => {
        const far = before ? Math.abs(value - before[what][k]) : 0;
        assert.ok(far < 0.01, `${layout}, p ${p}: the ${what} jumps by ${(far * 100).toFixed(1)}% at ${aspect.toFixed(3)}`);
      });
      before = now;
    }
  }
}

// ---- The solid shape ----

// Cutting the triangles leaves a solid closed, as large as before, and with its front outside.
const longestSide = ({ vertices, indices }) => indices.reduce((longest, i, k) => {
  const next = indices[k % 3 === 2 ? k - 2 : k + 1], [from, to] = [i * VERTEX, next * VERTEX];
  return Math.max(longest, Math.hypot(...[0, 1, 2].map((n) => vertices[from + n] - vertices[to + n])));
}, 0);
const closed = { bottom: true };
for (const [what, make] of Object.entries({
  'a plate': (m) => m.slab(plate(1.1, 0.7, 0.1), 0, 0.1, 0.01, { ...closed, slope: [0.02, 0.01] }),
  'a prism': (m) => m.rotateX(0.5).rotateY(0.3).loft(polygon(6, 0.6), [[0, 0], [0, 0.9]], closed),
})) {
  const whole = solid(make), cut = solid((m) => {
    make(m);
    refine(m, 0.13);
  });
  looksOutwards(cut, `${what}, cut`);
  near(isClosed(cut, `${what}, cut`), isClosed(whole, what), 1e-6, `the volume of ${what} after the cut`);
  assert.ok(longestSide(whole) > 0.3 && longestSide(cut) <= 0.13 + 1e-6, `${what}: a side of ${longestSide(cut)}`);
}

const materials = new Set([...Object.values(MATERIAL), ENAMEL]), surfaces = new Set([0, 1, ...Object.values(SURFACE)]);
const stone = solid((m) => addRuby(m, facets(), RUBY.scale));
let triangles = 0, worst = 0;
for (const layout of LAYOUTS) {
  const { set, glass, behind } = buildSet(layout), { wheels, gauge, flaps } = PLACES[layout];
  triangles = Math.max(triangles, set.triangles + glass.triangles + behind.triangles);
  // Every wheel turns around its own middle, and so does the gauge.
  const round = new Map(wheels.map(([x, y, , radius], i) => [PART.wheel + i, { x, y, radius }]));
  round.set(PART.gauge, { ...gauge, radius: gauge.radius + 0.005 });
  for (const [what, data, parts] of [
    ['the set', set, [PART.still, PART.rotor, PART.gauge, PART.hand, ...flaps.map((_, i) => PART.flap + i)]],
    ['the glass', glass, [PART.still]],
    ['what is behind', behind, [PART.still, ...wheels.map((_, i) => PART.wheel + i)]],
  ]) {
    const where = `${layout}, ${what}`, found = new Set();
    assert.ok(data.vertices.every(Number.isFinite), `${where}: a number is missing`);
    assert.ok(data.indices.every((i) => i < data.count), `${where}: a triangle has a corner that is not there`);
    looksOutwards(data, where);
    for (let at = 0; at < data.vertices.length; at += VERTEX) {
      const [x, y, , , , , u, v, material, , part, surface] = data.vertices.subarray(at, at + VERTEX);
      const isOnSheet = u >= 0 && u <= 1 && v >= 0 && v <= 1, own = round.get(part);
      found.add(part);
      if (!materials.has(material)) assert.fail(`${where}: the material ${material}`);
      if (!surfaces.has(surface)) assert.fail(`${where}: the surface ${surface}`);
      if (!isOnSheet && (u !== -1 || v !== -1)) assert.fail(`${where}: the place ${u}, ${v} on the sheet`);
      const isRound = !own || Math.hypot(x - own.x, y - own.y) <= own.radius + 1e-6;
      if (!isRound) assert.fail(`${where}: the wheel ${part} wobbles`);
    }
    assert.deepEqual([...found].sort((a, b) => a - b), parts, `${where}: its parts`);
  }

  // The two gears mesh: on the line between their axes, a tooth of one is in a gap of the other.
  const tooth = (part, teeth, middle, towards) => { // where the line is, in teeth from the middle of one
    let [far, sin, cos] = [0, 0, 0];
    for (const isSum of [false, true]) for (let at = 0; at < set.vertices.length; at += VERTEX) {
      if (set.vertices[at + 10] !== part) continue;
      const x = set.vertices[at] - middle[0], y = set.vertices[at + 1] - middle[1], radius = Math.hypot(x, y);
      if (!isSum) far = Math.max(far, radius);
      else if (radius > far - 1e-4) {
        sin += Math.sin(teeth * Math.atan2(y, x));
        cos += Math.cos(teeth * Math.atan2(y, x));
      }
    }
    return towards * teeth / TAU - Math.atan2(sin, cos) / TAU;
  };
  const { x, y } = gauge, apart = tooth(PART.rotor, TEETH.ruby, [0, 0], Math.atan2(y, x))
    + tooth(PART.gauge, TEETH.gauge, [x, y], Math.atan2(-y, -x));
  near(Math.abs(apart - Math.round(apart)), 0.5, 1e-3, `${layout}: the gears of the ruby and of the gauge, in teeth`);

  // From nowhere on the way does the reader look out of the set, or see much
  // of the back of a triangle (the ends of fittings, and gaps between panels).
  const picture = PICTURES.find((one) => one.layout === layout), aspect = picture.width / picture.height;
  const [width, height] = [240, Math.round(240 / aspect)];
  for (const p of [0, 0.25, 0.6, 0.94]) {
    const state = stateOf(picture, p), { matrices } = partsAt(state, momentAt(state));
    const places = Array.from({ length: PART.count }, (_, part) => [...matrices.subarray(part * 16, part * 16 + 16)]);
    const { fronts, backs } = seen(viewOf(insideCamera(state), aspect), [
      { data: stone, places: [{ placeOf: () => M4.move(0, 0, RUBY.z) }] },
      ...[set, glass, behind].map((data) => ({ data, places: [{ placeOf: (part) => places[part] }] })),
    ], width, height);
    assert.equal(fronts + backs, width * height, `${layout}, p ${p}: the pixels with something in them`);
    worst = Math.max(worst, backs / (fronts + backs));
  }
}
assert.ok(worst < 0.01, `${(worst * 100).toFixed(2)}% of a picture shows the back of triangles`);

for (const layout of LAYOUTS) {
  // The ring and the gauge turn by one tooth of their own, against each other.
  const angleAt = (p, part) => {
    const matrix = partsAt({ p, layout }, momentAt({ p, layout })).matrices.subarray(part * 16);
    return Math.atan2(matrix[1], matrix[0]) * 180 / Math.PI;
  };
  near((angleAt(1, PART.rotor) - angleAt(0, PART.rotor)) * TEETH.ruby / 360, -1, 1e-4, `${layout}: the ring, in teeth`);
  near((angleAt(1, PART.gauge) - angleAt(0, PART.gauge)) * TEETH.gauge / 360, 1, 1e-4, `${layout}: the gauge, in teeth`);
  // Of the flaps on one hinge, one is there.
  const { flaps } = PLACES[layout], hinges = [...new Set(flaps.map(({ x }) => x))];
  for (let i = 0; i <= 250; i++) {
    const state = { p: i / 250, layout }, parts = partsAt(state, momentAt(state));
    const there = flaps.filter((_, k) => parts.matrices[(PART.flap + k) * 16] !== 0).map(({ x }) => x);
    assert.deepEqual([...there].sort(), [...hinges].sort(), `${layout}, p ${state.p}: the hinges with a flap`);
    if (parts.flap[2]) assert.ok(there.includes(parts.flap[0]), `${layout}, p ${state.p}: the shadow of no flap`);
  }
}

// ---- The words: each is inside its cell of the sheet, and none covers another ----

const cells = Object.entries(CELLS)
  .map(([name, [x, y, width, height]]) => ({ name, box: [x, y, x + width, y + height] }));
cells.forEach(({ name, box }, i) => {
  assert.ok(isInside(box, [0, 0, SHEET.width, SHEET.height]), `${name} is outside the sheet`);
  for (const other of cells.slice(i + 1)) assert.ok(!overlap(box, other.box), `${name} and ${other.name} overlap`);
});
const { widths } = readWoff2(fs.readFileSync(new URL('fonts/barlow-condensed-600.woff2', folder)));
const widthOf = (text) => [...text].reduce((sum, c) => sum + widths.get(c.codePointAt(0)), 0);
for (const [name, ems] of Object.entries(NAMES)) near(ems, widthOf(name), 0.03, `the width of ${name} in em`);

/** A pen that draws nothing, and writes down where each text would be */
function pen(texts) {
  const own = { textAlign: 'start', textBaseline: 'alphabetic', letterSpacing: '0px' }, kept = [];
  let matrix = [1, 0, 0, 1, 0, 0];
  const point = ([a, b, c, d, e, f], x, y) => [a * x + c * y + e, b * x + d * y + f];
  const move = ([a, b, c, d, e, f]) => {
    const [x0, y0] = point(matrix, 0, 0), way = (x, y) => point(matrix, x, y).map((v, k) => v - [x0, y0][k]);
    matrix = [...way(a, b), ...way(c, d), ...point(matrix, e, f)];
  };
  const write = (text, x, y, edge = 0) => {
    assert.equal(own.textAlign, 'center', `${text} starts at another place`);
    const size = +/([\d.]+)px/.exec(own.font)[1];
    const half = (widthOf(text) * size + parseFloat(own.letterSpacing) * text.length) / 2 + edge;
    // A capital is 0.70 em high, and some letters go 0.20 em below their line.
    const [up, down] = own.textBaseline === 'middle' ? [0.35, 0.35] : [0.70, /[gjpqy_]/.test(text) ? 0.20 : 0.01];
    const corners = [[x - half, y - up * size - edge], [x + half, y + down * size + edge]];
    texts.push({ text, box: boxOf(corners.map(([px, py]) => point(matrix, px, py))) });
  };
  const acts = {
    save: () => { kept.push([matrix, { ...own }]); },
    restore: () => {
      const [before, values] = kept.pop();
      matrix = before;
      Object.assign(own, values);
    },
    translate: (x, y) => move([1, 0, 0, 1, x, y]),
    scale: (x, y) => move([x, 0, 0, y, 0, 0]),
    rotate: (angle) => move([Math.cos(angle), Math.sin(angle), -Math.sin(angle), Math.cos(angle), 0, 0]),
    fillText: (text, x, y) => write(text, x, y),
    strokeText: (text, x, y) => write(text, x, y, own.lineWidth / 2),
  };
  return new Proxy(own, { get: (_, name) => own[name] ?? acts[name] ?? (() => {}) });
}
const texts = [];
globalThis.document = { createElement: () => canvasOf(pen(texts)) };
drawSheet();
assert.deepEqual([...new Set(texts.map(({ text }) => text))].sort(), [
  ...Object.keys(NAMES), 'access', 'log', '403', '429', '200', 'tokens', 'RUBY INSIDE NGINX', 'mruby',
].sort(), 'the words on the sheet');
texts.forEach(({ text, box }, i) => {
  const where = `${text} at ${box.map(Math.round)}`, own = cells.find((cell) => isInside(box, cell.box));
  assert.ok(own, `${where} is in no cell`);
  if (own.name in NAMES || /^\d+$/.test(own.name)) assert.equal(own.name, text, `${where} is in another cell`);
  for (const other of texts.slice(i + 1)) {
    assert.ok(other.text === text || !overlap(box, other.box), `${where} covers ${other.text}`);
  }
});
for (const layout of LAYOUTS) { // The four rows of the list end inside it, without the margin of their cells.
  const { x, y, width, height } = PLACES[layout].list;
  const box = [x - width / 2, y - height / 2, x + width / 2, y + height / 2];
  const rows = wordsAt(momentAt({ p: 1, layout }), 400, 1)
    .filter(({ at: [px, py] }) => isInside([px, py, px, py], box));
  assert.equal(rows.length, 4, `${layout}: the rows of the list`);
  for (const row of rows) assert.ok(row.at[0] + row.width / 2 < box[2] + 0.02, `${layout}: a row is too long`);
}

// ---- Paints ----
for (const name of Object.keys(SCHEMES)) {
  const { color, coat } = insidePalette(name);
  for (const id of materials) {
    const paint = [...color.subarray(id * 4, id * 4 + 4), ...coat.subarray(id * 4, id * 4 + 3)];
    assert.ok(paint.every((x) => x >= 0 && x <= 1) && paint[3] > 0, `${name}, material ${id}: ${paint}`);
  }
}

// ---- What the shaders get. A stand-in for the browser draws nothing, but
// knows the uniforms of each shader and which of them were set. ----

globalThis.document = { createElement: () => canvasOf(anything()) };
const counted = { uLightFrom: 'uLights', uLightTo: 'uLights', uLightColor: 'uLights' };
let drawn = [], quads = null;
/** What a draw depends on, by name: its program, its array, its uniforms and, for the flat pictures, their vertices */
const note = (program, array) => {
  const own = { program: program.number, array: String([...array.enabled]), quads: String(quads) };
  for (const [name, list] of program.values) {
    // The shader reads as many lights as there are. What another picture has left behind them has no effect.
    const [lights] = program.values.get('uLights') ?? [0], size = name === 'uLightColor' ? 3 : 4;
    own[name] = String(name in counted ? list.slice(0, lights * size) : list);
  }
  drawn.push(own);
  quads = null;
};
const browserOf = (width, height) => {
  const browser = standIn({ counted, onDraw: note });
  Object.assign(browser.gl, {
    drawingBufferWidth: width, drawingBufferHeight: height, DYNAMIC_DRAW: 'changes',
    bufferData: (target, data, use) => { if (use === 'changes') quads = data; },
  });
  return browser;
};
const browser = browserOf(1440, 900), stage = await loadInside(canvasOf(browser.gl));
browser.programs.forEach((program, i) => { program.number = i; });
assert.equal(browser.programs.length, Object.keys(SHADERS).length);
/** The draws of one picture */
const draw = (state, look) => {
  drawn = [];
  stage.draw(state, look);
  return drawn;
};

// prepare() bakes a set once, and draw() bakes one that was not prepared.
stage.prepare('wide');
const baked = drawn.length;
stage.prepare('wide');
assert.ok(baked > 100 && drawn.length === baked, `${baked} draws for the light of a set, then ${drawn.length}`);
assert.ok(draw({ p: 0, layout: 'wide' }).length < 20, 'a picture bakes its set again');
assert.ok(draw({ p: 0, layout: 'tall' }).length > 100, 'a picture of a set without its light');

// The same state gives the same picture, whatever came before.
const schemes = Object.keys(SCHEMES);
const states = LAYOUTS.flatMap((layout) =>
  [0, 0.05, 0.08, 0.149, 0.166, 0.227, 0.33, 0.414, 0.462, 0.5, 0.62, 0.82, 0.856, 0.94, 1]
    .map((p, i) => [{ p, layout, ax: AX }, { scheme: schemes[i % 3], light: [i / 40, 0, 0] }]));
const down = states.map((state) => draw(...state)), up = states.toReversed().map((state) => draw(...state)).reverse();
states.forEach(([state, { scheme, light }], i) => {
  const where = `${state.layout}, p ${state.p}`;
  assert.ok(down[i].length >= 8, `${where}: ${down[i].length} draws`);
  assert.equal(up[i].length, down[i].length, `${where}: the draws on the way back up`);
  down[i].forEach((own, k) => {
    for (const name in own) assert.ok(own[name] === up[i][k][name], `${where}: another ${name} on the way back up`);
    if (own.uColor) assert.equal(own.uColor, String(insidePalette(scheme).color), `${where}: the paints`);
    if (own.uKey) assert.equal(own.uKey, String(light), `${where}: the lamps`);
    if (own.uPicture) assert.equal(own.array, '0', `${where}: what is behind is drawn from its three corners`);
  });
});
assert.equal(new Set(down.map((draws) => JSON.stringify(draws))).size, states.length, 'two places show one picture');
assert.ok(browser.programs.every((program) => program.draws > 0), 'a shader is not used');
// Another size of the canvas
Object.assign(browser.gl, { drawingBufferWidth: 643, drawingBufferHeight: 1398 });
assert.ok(draw({ p: 0.5, layout: 'tall' }).some(({ uSize }) => uSize === '643,1398'), 'the old size of the canvas');

// A missing uniform is found.
{
  const { gl } = browserOf(1440, 900), get = (own, name) => (name === 'uniform1f' ? () => {} : own[name]);
  const deaf = await loadInside(canvasOf(new Proxy(gl, { get })));
  assert.throws(() => deaf.prepare('wide'), /is not set when its shader draws/);
}
// The browser takes the context away, or the page gives it back.
{
  const { gl } = browserOf(8, 8), events = [], heard = {};
  const addEventListener = (name, listen) => { heard[name] = listen; };
  const lost = await loadInside({ ...canvasOf(gl), addEventListener }, { onLost: () => events.push('lost') });
  heard.webglcontextlost({ preventDefault: () => events.push('kept') });
  gl.getExtension = (name) => ({ loseContext: () => events.push(name) });
  lost.dispose();
  assert.deepEqual(events, ['kept', 'lost', 'WEBGL_lose_context']);
  await assert.rejects(loadInside(canvasOf(null)), /no WebGL 2/);
}

const backs = (worst * 100).toFixed(2), shaders = browser.programs.length;
console.log(`test-home-inside: ok; ${moments.length} moments, ${triangles} triangles, ${backs}% backs, `
  + `${cells.length} cells, ${shaders} shaders`);

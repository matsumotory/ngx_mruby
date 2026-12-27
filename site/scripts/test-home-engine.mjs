// The model of the engine from which the pictures of the home page are made
// (art/engine/model/): the camera, the solid shape, the decals, the paints,
// and the mark by which the pictures are known to show this engine.
//
//   node scripts/test-home-engine.mjs
import assert from 'node:assert/strict';
import { at3, isClosed, looksOutwards, near, seen, solid } from './lib/home-machine.mjs';
import { engineMark, isSameEngine } from './lib/home-stills.mjs';

const folder = new URL('../art/engine/model/', import.meta.url);
const read = (name) => import(new URL(name, folder));
const { aim, compose, engineAt, viewMatrix } = await read('camera.js');
const { CELLS, OUTLINES, SHEET } = await read('decals.js');
const { OUTLET, PART, PIECE, RUBY, buildEngine, partMatrices, piecesApart } = await read('engine.js');
const { M4, VERTEX, dot, plate, polygon, roundPlate } = await read('mesh.js');
const { MATERIAL, SCHEMES, palette } = await read('paint.js');
const { SHINE, addRuby, facets } = await read('ruby.js');

const DEGREE = Math.PI / 180;
const SIZES = [[1440, 900], [1920, 1080], [820, 1180], [402, 874]];
// The end of the way in: a direction and a size of the ruby
const END = { yaw: -9 * DEGREE, pitch: -8 * DEGREE, radius: 0.09 };

// ---- The camera. The renders are made with viewMatrix, and what lies over
// them on the page has its place from engineAt. ----
const project = (matrix, p, width, height) => {
  const [x, y] = M4.point(matrix, p), w = matrix[3] * p[0] + matrix[7] * p[1] + matrix[11] * p[2] + matrix[15];
  return [(x / w + 1) / 2 * width, (1 - y / w) / 2 * height];
};
for (const [width, height] of SIZES) {
  const { view: start } = compose(width, height), view = { ...start, near: { ...END, x: 0.6, y: 0.5 } };
  let before = Infinity;
  for (let i = 0; i <= 20; i++) {
    const approach = i / 20, camera = aim(view, approach, width, height), matrix = viewMatrix(camera);
    for (const z of [OUTLET[2], RUBY.z, 0.6]) {
      const at = engineAt(view, approach, width, height, z), where = `${width}x${height}, approach ${approach}, z ${z}`;
      const [x, y] = project(matrix, [0, 0, z], width, height);
      near(at.x, x, 1e-6, `${where}: x of engineAt and of the drawing`);
      near(at.y, y, 1e-6, `${where}: y of engineAt and of the drawing`);
      // A small step to the right in the picture, in pixels
      const step = 1e-5, beside = camera.right.map((c, k) => (k === 2 ? z : 0) + c * step);
      const [x1, y1] = project(matrix, beside, width, height);
      near(at.scale, Math.hypot(x1 - x, y1 - y) / step, at.scale * 1e-3, `${where}: the pixels of a unit`);
    }
    assert.ok(camera.distance < before, `${width}x${height}: the camera goes back at ${approach}`);
    before = camera.distance;
  }
  // At the end the ruby has the place and the size that the view asks for.
  const at = engineAt(view, 1, width, height, 0.34);
  near(at.x, 0.6 * width, 1e-6, 'x of the ruby at the end of the way in');
  near(at.y, 0.5 * height, 1e-6, 'y of the ruby at the end of the way in');
  near(at.scale * RUBY.radius, END.radius * height, 1e-6, 'the radius of the ruby at the end of the way in');
  // At the start the line of the red light is where the composition says.
  near(engineAt(start, 0, width, height, OUTLET[2]).x, start.x * width, 1e-6, 'x of the red light at the start');
}

// ---- Solid shapes: no triangle looks the other way, and none is missing ----
const closed = { bottom: true };
for (const [what, make] of Object.entries({
  'a plate': (m) => m.slab(plate(1, 0.6, [0.1, 0, 0.2, 0.05]), 0, 0.1, 0.01, closed),
  'a plate with a slope': (m) => m.slab(OUTLINES.front, 0, 0.1, 0.006, { ...closed, slope: [0.026, 0.016] }),
  'a plate with a notch': (m) => m.slab(OUTLINES.face, 0, 0.1, 0.005, { ...closed, crown: 0.3 }),
  'a clockwise plate': (m) => m.slab(plate(1, 0.6).reverse(), 0, 0.1, 0.01, closed),
  'a round plate': (m) => m.loft(roundPlate(1, 0.6, 0.1), [[0, 0], [0, 0.2], [0.05, 0.25, 1, 1]], closed),
  'a turned body': (m) => m.lathe([[0, 0], [0.5, 0], [0.5, 0.3], [0.2, 0.5, 1, 1], [0, 0.5]], 24),
  'a prism in another place': (m) =>
    m.move(1, 2, 3).rotateX(1).rotateY(2).rotateZ(3).loft(polygon(6, 0.4), [[0, 0], [0, 1]], closed),
  'the ruby': (m) => addRuby(m, facets(), RUBY.radius),
})) {
  const data = solid(make);
  looksOutwards(data, what);
  isClosed(data, what);
}
// What can be wrong is found.
const cube = solid((m) => m.loft(plate(1, 1, 0), [[0, 0], [0, 1]], closed));
assert.throws(() => isClosed({ ...cube, indices: cube.indices.slice(3) }, 'planted'), /planted: 3 edges/);
assert.throws(() => looksOutwards({ ...cube, indices: cube.indices.toReversed() }, 'planted'), /looks the other way/);

// The ruby is convex and has all of its facets.
{
  const planes = facets(), stone = solid((m) => addRuby(m, planes, 1)), faces = new Set();
  for (let i = 0; i < stone.count; i++) {
    const p = at3(stone, i), normal = at3(stone, i, 3);
    faces.add(planes.findIndex((plane) => dot(plane, normal) > 1 - 1e-6));
    for (const plane of planes) assert.ok(dot(plane, p) < plane[3] + 1e-5, 'a corner of the ruby is outside a facet');
  }
  assert.deepEqual([...faces].sort((a, b) => a - b), planes.map((_, i) => i), 'the facets that show');
  for (const facet of Object.keys(SHINE)) assert.ok(planes[facet][2] < 0, `the facet ${facet}, which shines, is not one of the point`);
}

// The engine itself. Its parts are open where another part hides it, so the
// camera looks for holes: along the way in, it must not see the back of a
// triangle first. Slits at a few joints show less than 0.5 percent. When the
// engine comes apart, the dark gaps below its heads show more.
const { body, bank } = buildEngine();
const materials = new Set(Object.values(MATERIAL));
for (const [what, data, parts] of [
  ['the middle', body, [PART.body, PART.wheel, PART.rotor, ...[0, 1, 2, 3, 4, 5, 6, 7].map((k) => PART.petal + k)]],
  ['a cylinder', bank, [0, 1, 2, 3, 4].map((k) => PART.bank + k)],
]) {
  assert.ok(data.vertices.every(Number.isFinite), `${what}: a number is missing`);
  assert.ok(data.indices.every((i) => i < data.count), `${what}: a triangle has a corner that is not there`);
  looksOutwards(data, what);
  const found = new Set(), pieces = new Set();
  for (let i = 0; i < data.count; i++) {
    found.add(data.vertices[i * VERTEX + 10]);
    pieces.add(Math.floor(data.vertices[i * VERTEX + 11] / 2));
    assert.ok(materials.has(data.vertices[i * VERTEX + 8]), `${what}: an unknown material`);
  }
  assert.deepEqual([...found].sort((a, b) => a - b), parts, `${what}: its parts`);
  assert.deepEqual([...pieces].sort(), data === bank ? Object.values(PIECE).sort() : [0], `${what}: its pieces`);
}
let worst = 0;
const stone = solid((m) => addRuby(m, facets(), RUBY.radius));
// Where a vertex of cylinder k goes when the engine comes apart
const movedApart = (apart, k) => {
  const [barrel, head, gasket] = piecesApart(apart).subarray(k * 4);
  const isPipe = (i) => bank.vertices[i * VERTEX + 8] === MATERIAL.pipe;
  return ([x, y, z], i) => {
    if (bank.vertices[i * VERTEX + 10] !== PART.bank) return [x, y, z];
    const along = isPipe(i) ? (y - 0.06) / 1.30 : (y - 0.60) / 0.60, longer = head * Math.min(1, Math.max(0, along));
    const ways = { [PIECE.barrel]: barrel, [PIECE.head]: head, [PIECE.gasket]: gasket, [PIECE.lead]: longer };
    return [x, y + (ways[Math.floor(bank.vertices[i * VERTEX + 11] / 2)] ?? 0), z];
  };
};
for (const [width, height] of [[1440, 900], [402, 874]]) {
  for (const [approach, open, apart] of [
    [0, 0, 0], [0.5, 0, 0], [0.9, 0.3, 0], [1, 1, 0], [0, 0, 0.5], [0, 0, 1], [0.6, 0, 1],
  ]) {
    const { view } = compose(width, height), camera = aim({ ...view, near: END }, approach, width, height);
    const matrices = partMatrices({ open, apart }), part = (k) => [...matrices.subarray(k * 16, k * 16 + 16)];
    const { fronts, backs } = seen(viewMatrix(camera), [
      { data: stone, places: [{ placeOf: () => M4.move(0, 0, RUBY.z) }] },
      { data: body, places: [{ placeOf: part }] },
      {
        data: bank,
        places: [0, 1, 2, 3].map((k) => ({ placeOf: (id) => part(id + k * PART.stride), moved: movedApart(apart, k) })),
      },
    ], 360, Math.round(360 * height / width));
    const share = backs / (fronts + backs), percent = (share * 100).toFixed(2);
    const where = `${width}x${height}, approach ${approach}, apart ${apart}`;
    assert.ok(fronts > 10000, 'the engine is not in the picture');
    assert.ok(share < (apart ? 0.03 : 0.005), `${where}: ${percent}% of the engine shows its inside`);
    if (!apart) worst = Math.max(worst, share);
  }
}
// Coming apart moves the parts on their axes: the ruby has no part of its
// own and stays, everything else goes away from it, and back.
{
  const together = partMatrices({}), apart = partMatrices({ apart: 1 });
  assert.deepEqual(partMatrices({ apart: 0 }), together);
  const way = (part) => Math.hypot(...[12, 13, 14].map((i) => apart[part * 16 + i] - together[part * 16 + i]));
  for (const part of [PART.wheel, PART.rotor, PART.petal, PART.petal + 7, PART.bank + 1, PART.bank + PART.stride + 3]) {
    assert.ok(way(part) > 0.04, `part ${part} goes ${way(part)} when the engine comes apart`);
  }
  assert.equal(way(PART.body), 0, 'the middle stays');
  assert.ok(piecesApart(0).every((x) => x === 0));
  for (let k = 0; k < 4; k++) { // the head goes farthest, then the gasket, then the barrel
    const [barrel, head, gasket] = piecesApart(1).subarray(k * 4);
    assert.ok(head > gasket && gasket > barrel && barrel > 0.1, `cylinder ${k}: ${barrel}, ${gasket}, ${head}`);
  }
}

// ---- Decals: every plate has a place of its own on the sheet ----
const cells = Object.entries(CELLS);
for (const [i, [name, a]] of cells.entries()) {
  assert.ok(a.x >= 0 && a.y >= 0 && a.x + a.width <= SHEET && a.y + a.height <= SHEET, `${name} is outside the sheet`);
  for (const [other, b] of cells.slice(i + 1)) {
    const apart = a.x + a.width < b.x || b.x + b.width < a.x || a.y + a.height < b.y || b.y + b.height < a.y;
    assert.ok(apart, `${name} and ${other} overlap on the sheet of decals`);
  }
  const outline = OUTLINES[name.replace(/\d$/, '')];
  for (const [x, y] of outline ?? []) {
    const isInside = x > a.box[0] && x < a.box[2] && y > a.box[1] && y < a.box[3];
    assert.ok(isInside, `the plate ${name} is larger than its drawing`);
  }
}

// ---- Paints ----
for (const name of Object.keys(SCHEMES)) {
  const { color, coat, inks } = palette(name);
  for (const [material, id] of Object.entries(MATERIAL)) {
    const paint = [...color.subarray(id * 4, id * 4 + 4), ...coat.subarray(id * 4, id * 4 + 4)];
    assert.ok(paint.slice(0, 7).every((x) => x >= 0 && x <= 1) && paint[3] > 0, `${name}, ${material}: ${paint}`);
  }
  assert.ok(inks.length === 6 && inks.every((x) => x > 0 && x <= 1), `${name}: the inks`);
}

// ---- The mark by which the rendered pictures are known to show this engine.
// The last digit of a number depends on the processor. ----
const mark = await engineMark(), movedBy = (way) => ({ ...mark, sums: mark.sums.map((sum) => sum + way) });
assert.ok(isSameEngine(await engineMark(), mark), 'one engine has two marks');
assert.ok(isSameEngine(movedBy(0.000001), mark), 'the last digits make another engine');
// The smallest numbers of the paints, which move the sums least, one at a time, by a hundredth of themselves
const numbersOf = (paint) => Object.entries(paint).flatMap(([key, value]) => (typeof value === 'number' ? [[paint, key]] : value && typeof value === 'object' ? numbersOf(value) : []));
const size = ([paint, key]) => Math.abs(paint[key]);
for (const [paint, key] of numbersOf(SCHEMES).filter(size).sort((a, b) => size(a) - size(b)).slice(0, 12)) {
  const value = paint[key];
  paint[key] = value * 1.01;
  const isSame = isSameEngine(await engineMark(), mark);
  paint[key] = value;
  assert.ok(!isSame, `another ${key} (${value}) leaves the same engine`);
}
assert.ok(isSameEngine(await engineMark(), mark), 'a paint has not come back');
assert.ok(!isSameEngine({ ...mark, kind: mark.kind.replace(/^./, 'x') }, mark), 'another word leaves the same engine');
assert.ok(!isSameEngine(undefined, mark), 'pictures without a mark show the engine');

const count = body.triangles + 4 * bank.triangles + stone.triangles;
console.log(`test-home-engine: ok; ${count} triangles, ${(worst * 100).toFixed(2)}% slits, ${cells.length} drawings, ${Object.keys(SCHEMES).length} paints`);

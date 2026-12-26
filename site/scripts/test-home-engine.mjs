// The engine of the home page (src/home-page/engine/), as far as it can be
// tested without a graphics processor: the camera, the solid shape, the
// decals, what the shaders get, and the motion.
//
//   node scripts/test-home-engine.mjs
import assert from 'node:assert/strict';

const folder = new URL('../src/home-page/engine/', import.meta.url);
const read = (name) => import(new URL(name, folder));
const { aim, compose, engineAt, viewMatrix } = await read('camera.js');
const { CELLS, OUTLINES, SHEET, drawDecals } = await read('decals.js');
const { OUTLET, PART, PIECE, RUBY, buildEngine, partMatrices, piecesApart } = await read('engine.js');
const { M4, Mesh, VERTEX, cross, dot, plate, polygon, roundPlate } = await read('mesh.js');
const { MATERIAL, SCHEMES, enginePalette, palette } = await read('paint.js');
const { addRuby, facets } = await read('ruby.js');
const { SHADERS } = await read('shaders.js');
const { REPAINT, REST, createDirector } = await read('director.js');
const { loadStage } = await read('stage.js');

const near = (got, want, tolerance, what) =>
  assert.ok(Math.abs(got - want) <= tolerance, `${what}: ${got}, not ${want}`);
const minus = (a, b) => a.map((x, i) => x - b[i]);
const DEGREE = Math.PI / 180;
const SIZES = [[1440, 900], [1920, 1080], [820, 1180], [402, 874]];
// The end of the way in, where the mechanism takes over: its direction and
// a size of the ruby
const END = { yaw: -9 * DEGREE, pitch: -8 * DEGREE, radius: 0.09 };

// ---- The camera. The page lays the picture, the engine and the mechanism
// over each other with engineAt, and the engine is drawn with viewMatrix. ----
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
  // At the end the ruby has the place and the size that the page asks for.
  const at = engineAt(view, 1, width, height, 0.34);
  near(at.x, 0.6 * width, 1e-6, 'x of the ruby at the end of the way in');
  near(at.y, 0.5 * height, 1e-6, 'y of the ruby at the end of the way in');
  near(at.scale * RUBY.radius, END.radius * height, 1e-6, 'the radius of the ruby at the end of the way in');
  // At the start the line of the red light is where the composition says.
  near(engineAt(start, 0, width, height, OUTLET[2]).x, start.x * width, 1e-6, 'x of the red light at the start');
}

// ---- Solid shapes: no triangle looks the other way, and none is missing ----
const at3 = ({ vertices }, i, offset = 0) => [...vertices.subarray(i * VERTEX + offset, i * VERTEX + offset + 3)];
const triangles = function* ({ indices }) {
  for (let t = 0; t < indices.length; t += 3) yield [indices[t], indices[t + 1], indices[t + 2]];
};
/**
 * Every triangle looks to the side of the normals of its corners. A narrow
 * outline can fold over itself when it shrinks. The triangles of the fold
 * look the other way, and nobody sees them, because others that look the
 * right way cover them in the same plane.
 */
function looksOutwards(data, what) {
  const right = new Map(), folds = [];
  for (const corners of triangles(data)) {
    const [a, b, c] = corners.map((i) => at3(data, i)), face = cross(minus(b, a), minus(c, a));
    const size = Math.hypot(...face);
    if (size < 1e-12) continue;
    const normal = face.map((x) => x / size), part = data.vertices[corners[0] * VERTEX + 10];
    if (!corners.every((i) => dot(face, at3(data, i, 3)) > 0)) folds.push({ corners: [a, b, c], normal, part });
    else if (right.has(part)) right.get(part).push({ corners: [a, b, c], normal });
    else right.set(part, [{ corners: [a, b, c], normal }]);
  }
  for (const { corners: [a, b, c], normal, part } of folds) {
    const middle = a.map((x, k) => (x + b[k] + c[k]) / 3);
    const isCovered = [a, b, c].every((corner) => {
      const spot = corner.map((x, k) => x * 0.8 + middle[k] * 0.2);
      return (right.get(part) ?? []).some(({ corners, normal: up }) =>
        dot(up, normal) < -0.99 && Math.abs(dot(minus(spot, corners[0]), up)) < 2e-6
        && corners.every((from, k) => dot(cross(minus(corners[(k + 1) % 3], from), minus(spot, from)), up) >= -1e-9));
    });
    assert.ok(isCovered, `${what}: the triangle at ${a.map((x) => x.toFixed(3))} looks the other way`);
  }
  return folds.length;
}
/** Every edge has a triangle on both sides, and the solid holds a volume. */
function isClosed(data, what) {
  const name = (i) => at3(data, i).map((x) => Math.round(x * 5e4)).join(), edges = new Map();
  let volume = 0;
  for (const corners of triangles(data)) {
    const names = corners.map(name);
    if (new Set(names).size < 3) continue; // no area once equal corners are joined
    names.forEach((from, k) => {
      const to = names[(k + 1) % 3], key = from < to ? `${from} ${to}` : `${to} ${from}`;
      edges.set(key, (edges.get(key) ?? 0) + (from < to ? 1 : -1));
    });
    const [a, b, c] = corners.map((i) => at3(data, i));
    volume += dot(a, cross(b, c)) / 6;
  }
  const open = [...edges].filter(([, count]) => count !== 0).map(([edge]) => edge);
  assert.equal(open.length, 0, `${what}: ${open.length} edges have a triangle on one side only, such as ${open[0]}`);
  assert.ok(volume > 0, `${what}: the volume is ${volume}`);
}
const solid = (make) => {
  const m = new Mesh();
  make(m);
  return m.data();
};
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
  const count = /const int FACETS = (\d+);/.exec(SHADERS.ruby[1])[1];
  assert.equal(planes.length, +count, 'the facets of the shader');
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
/** Draws triangles into a small picture and counts what shows its front or its back. */
function seen(matrix, solids, width, height) {
  const depths = new Float64Array(width * height).fill(Infinity), backs = new Uint8Array(width * height);
  for (const { data, places } of solids) {
    for (const { placeOf, moved = (p) => p } of places) {
      const points = Array.from({ length: data.count }, (_, i) => {
        const world = M4.point(placeOf(data.vertices[i * VERTEX + 10]), moved(at3(data, i), i));
        const [x, y, z] = M4.point(matrix, world);
        const w = matrix[3] * world[0] + matrix[7] * world[1] + matrix[11] * world[2] + matrix[15];
        return [(x / w + 1) / 2 * width, (y / w + 1) / 2 * height, w > 0 ? z / w : NaN];
      });
      for (const corners of triangles(data)) {
        const [a, b, c] = corners.map((i) => points[i]);
        const area = (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0]);
        if (!(Math.abs(area) > 1e-9) || Number.isNaN(a[2] + b[2] + c[2])) continue;
        const [x0, x1] = [Math.min(a[0], b[0], c[0]), Math.max(a[0], b[0], c[0])];
        const [y0, y1] = [Math.min(a[1], b[1], c[1]), Math.max(a[1], b[1], c[1])];
        for (let y = Math.max(0, Math.ceil(y0 - 0.5)); y <= Math.min(height - 1, y1 - 0.5); y++) {
          for (let x = Math.max(0, Math.ceil(x0 - 0.5)); x <= Math.min(width - 1, x1 - 0.5); x++) {
            const turn = (p, q) => (p[0] - x - 0.5) * (q[1] - y - 0.5) - (p[1] - y - 0.5) * (q[0] - x - 0.5);
            const u = turn(b, c) / area, v = turn(c, a) / area;
            if (u < 0 || v < 0 || u + v > 1) continue;
            const depth = u * a[2] + v * b[2] + (1 - u - v) * c[2], i = y * width + x;
            if (depth >= depths[i]) continue;
            depths[i] = depth;
            backs[i] = area > 0 ? 1 : 2;
          }
        }
      }
    }
  }
  return { fronts: backs.filter((b) => b === 1).length, backs: backs.filter((b) => b === 2).length };
}
let worst = 0;
const stone = solid((m) => addRuby(m, facets(), RUBY.radius));
// Where a vertex of cylinder k goes when the engine comes apart, as the shader does it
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
  for (const { color, coat, inks } of [palette(name), enginePalette(name)]) {
    for (const [material, id] of Object.entries(MATERIAL)) {
      const paint = [...color.subarray(id * 4, id * 4 + 4), ...coat.subarray(id * 4, id * 4 + 4)];
      assert.ok(paint.slice(0, 7).every((x) => x >= 0 && x <= 1) && paint[3] > 0, `${name}, ${material}: ${paint}`);
    }
    assert.ok(inks.length === 6 && inks.every((x) => x > 0 && x <= 1), `${name}: the inks`);
  }
}

// ---- What the shaders get. A stand-in for the browser draws nothing, but
// knows the uniforms of each shader and which of them were set. ----
const anything = () => new Proxy(() => {}, { get: () => anything(), set: () => true, apply: () => anything() });
const TYPES = {
  int: ['INT', 1], float: ['FLOAT', 1], vec2: ['FLOAT_VEC2', 2], vec3: ['FLOAT_VEC3', 3], vec4: ['FLOAT_VEC4', 4],
  mat4: ['FLOAT_MAT4', 16], sampler2D: ['SAMPLER_2D', 1],
};
function standIn() {
  const programs = [], units = [];
  let current = null, unit = 0, array = null;
  const set = (at, value) => {
    assert.equal(at.program, current, `${at.name} is set while another program is selected`);
    const list = typeof value === 'number' ? [value] : [...value];
    assert.ok(list.every(Number.isFinite), `${at.name}: ${list}`);
    assert.equal(list.length, TYPES[at.type][1] * at.size, `the length of ${at.name}`);
    at.program.values.set(at.name, list);
  };
  const draw = () => {
    // On desktop OpenGL, a draw without an array at the location 0 is slow.
    assert.ok(array?.enabled.has(0), 'a draw without an array at the location 0');
    for (const { name, type } of current.uniforms) {
      assert.ok(current.values.has(name), `${name} is not set when its shader draws`);
      if (type === 'sampler2D') assert.ok(units[current.values.get(name)[0]], `${name} has no texture`);
    }
    current.draws++;
  };
  const gl = {
    createShader: (type) => ({ type }), shaderSource: (shader, text) => { shader.text = text; },
    createProgram: () => ({ shaders: [], values: new Map(), draws: 0 }),
    attachShader: (program, shader) => program.shaders.push(shader),
    linkProgram(program) {
      const text = program.shaders.map((shader) => shader.text.replace(/\/\/.*/g, '')).join('\n'), found = new Map();
      const numbers = Object.fromEntries([...text.matchAll(/const int (\w+) = (\d+);/g)].map((m) => [m[1], +m[2]]));
      for (const [, type, names] of text.matchAll(/\buniform\s+(\w+)\s+([^;]+);/g)) {
        for (const item of names.split(',')) {
          const [, name, size] = /(\w+)(?:\[(\w+)\])?/.exec(item);
          // As in a browser, a name that is only declared does not count.
          if (text.match(new RegExp(`\\b${name}\\b`, 'g')).length < 2) continue;
          found.set(name, { program, name, type, size: size ? numbers[size] ?? +size : 1 });
        }
      }
      program.uniforms = [...found.values()];
      programs.push(program);
    },
    getProgramParameter: (program, what) => (what === 'ACTIVE_UNIFORMS' ? program.uniforms.length : true),
    getActiveUniform: (program, i) => {
      const { name, type, size } = program.uniforms[i];
      return { name: size > 1 ? `${name}[0]` : name, type: TYPES[type][0] };
    },
    getUniformLocation: (program, name) => program.uniforms.find((u) => u.name === name.replace('[0]', '')),
    useProgram: (program) => { current = program; },
    createVertexArray: () => ({ enabled: new Set() }), bindVertexArray: (next) => { array = next; },
    enableVertexAttribArray: (location) => array.enabled.add(location),
    ...Object.fromEntries(['1i', '1f', '2fv', '3fv', '4fv'].map((kind) => [`uniform${kind}`, set])),
    uniformMatrix4fv: (at, transposed, value) => set(at, value),
    TEXTURE0: 0, activeTexture: (at) => { unit = at; }, bindTexture: (target, texture) => { units[unit] = texture; },
    createTexture: () => ({}), getExtension: (name) => (name.startsWith('KHR') ? null : {}),
    drawArrays: draw, drawArraysInstanced: draw, drawElements: draw, drawElementsInstanced: draw,
  };
  // Everything else does nothing, and every constant is its own name.
  const rest = (name) => (/^[A-Z]/.test(name) ? name : () => ({}));
  return { programs, gl: new Proxy(gl, { get: (own, name) => own[name] ?? rest(name) }) };
}
const browser = standIn();
const canvasOf = (context) => ({ width: 0, height: 0, addEventListener() {}, getContext: () => context });
globalThis.document = {
  hidden: false,
  createElement: () => canvasOf(anything()),
  addEventListener() {},
  removeEventListener() {},
};
const stage = await loadStage(canvasOf(browser.gl));
stage.resize(1440, 900, 1);
const picture = { ...compose(1440, 900), ...REST };
stage.render(picture);
stage.render({ ...picture, second: 1, requests: 0.5, approach: 0.5, open: 0.5, nextPaint: 'candy', repaint: 0.5 });
stage.render({ ...picture, approach: 0.06, apart: 0.5 });
assert.equal(browser.programs.length, Object.keys(SHADERS).length);
assert.ok(browser.programs.every((program) => program.draws > 0), 'a shader is not used');
// A missing uniform is found.
{
  const get = (own, name) => (name === 'uniform3fv' ? () => {} : own[name]), deaf = new Proxy(standIn().gl, { get });
  await assert.rejects(loadStage(canvasOf(deaf)), /is not set when its shader draws/);
}
assert.ok(drawDecals().sheet, 'the sheets of decals');

// ---- The motion, on a clock of the test ----
let clock = 0;
let frame = null;
performance.now = () => clock * 1000;
globalThis.requestAnimationFrame = (f) => { frame = f; return 1; };
globalThis.cancelAnimationFrame = () => { frame = null; };
const film = [];
const director = createDirector({ resize() {}, render: (state) => film.push({ clock, ...state }) });
/** Goes on for some seconds at 60 frames a second, and gives the states that were drawn. */
const play = (seconds) => {
  const from = film.length;
  for (const end = clock + seconds; clock < end;) {
    clock += 1 / 60;
    const now = frame;
    frame = null;
    now?.();
  }
  return film.slice(from);
};
const last = () => film.at(-1);
director.resize(1440, 900);
assert.equal(play(1).length, 1, 'an engine at rest is drawn once');
assert.ok(director.idle);
for (const [name, value] of Object.entries(REST)) assert.equal(last()[name], value, `${name} at rest`);
const atRest = last();

// A press runs the engine once.
assert.equal(director.rev(), true);
const run = [...play(0.5)];
assert.equal(director.rev(), false, 'a press during a run starts a second one');
run.push(...play(4));
assert.ok(director.idle, 'the engine does not come to rest');
assert.ok(run.at(-1).clock - run[0].clock < 3, 'a run takes three seconds or more');
assert.ok(run.some((state) => state.run === 1) && run.some((state) => state.fire > 1.3), 'the engine does not run');
// No light goes on and off more than once (WCAG 2.3.1 allows three in a second).
for (const light of ['fire', 'pulse', 'requests']) {
  const values = run.map((state) => state[light]);
  let turns = 0;
  for (let i = 2; i < values.length; i++) if (values[i - 1] > values[i - 2] && values[i] < values[i - 1]) turns++;
  assert.ok(turns <= 1, `${light} goes up and down ${turns} times in a run`);
}
// The last picture is the first one: the teeth and the holes are where they were.
const { crank, ...rest } = run.at(-1), { crank: crankBefore, ...before } = atRest;
assert.deepEqual({ ...rest, clock: 0 }, { ...before, clock: 0 });
const turned = (crank - crankBefore) / (2 * Math.PI);
for (const [what, steps] of [['the wheel', turned * 104], ['its holes', turned * 12], ['the gear', turned / 2 * 48]]) {
  near(steps, Math.round(steps), 1e-6, `${what} after a run, in steps`);
}

// A new paint, and one more that waits for it
director.paint('candy');
play(REPAINT / 2);
assert.deepEqual([last().paint, last().nextPaint], ['midnight', 'candy']);
near(last().repaint, 0.5, 0.02, 'half of a repaint');
director.paint('gunmetal');
assert.equal(director.name, 'gunmetal');
play(REPAINT * 2.5);
assert.deepEqual([last().paint, last().nextPaint, last().repaint], ['gunmetal', null, 0]);
assert.ok(director.idle);

// The pointer turns the camera by three degrees at most, without a swing.
director.pointer(1, -1);
const angles = play(3).map((state) => (state.view.yaw - atRest.view.yaw) / DEGREE);
assert.ok(Math.max(...angles) <= 3 && angles.at(-1) > 2.5, `the camera turns by ${angles.at(-1)} degrees`);
assert.ok(angles.every((angle, i) => !i || angle >= angles[i - 1] - 1e-4), 'the camera swings over');
assert.ok(director.idle);

// The page sets what follows the scroll position, and gives it back.
director.set({ approach: 0.5, second: 1 });
play(0.1);
assert.deepEqual([last().approach, last().second], [0.5, 1]);
assert.equal(last().shade, 0, 'the dark behind the title is still there on the way in');
director.set({ approach: null, second: null });
play(0.1);
assert.ok(!('approach' in last()) && !('second' in last()));

// Without motion, everything is at once in its last picture.
director.rev();
director.paint('candy');
play(0.3);
director.paint('midnight');
director.still(true);
play(0.1);
for (const [name, value] of Object.entries({ ...REST, paint: 'midnight', nextPaint: null })) {
  assert.equal(last()[name], value, `${name} without motion`);
}
assert.equal(director.rev(), false);
director.pointer(1, 1);
assert.equal(play(1).length, 0, 'something moves without motion');

// Nothing is drawn while the engine is not visible or the tab is hidden.
director.still(false);
play(0.1);
director.visible(false);
director.rev();
assert.equal(play(1).length, 0, 'an engine that nobody sees is drawn');
director.visible(true);
globalThis.document.hidden = true;
assert.equal(play(1).length, 0, 'an engine in a hidden tab is drawn');
director.dispose();

const count = body.triangles + 4 * bank.triangles + stone.triangles;
const slits = (worst * 100).toFixed(2), shaders = browser.programs.length;
console.log(`test-home-engine: ok; ${count} triangles, ${slits}% slits, ${cells.length} drawings, ${shaders} shaders`);

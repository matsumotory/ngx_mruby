// Writes what Blender needs to photograph the engine of the home page, from the modules that also draw it there
// (site/src/home-page/engine/). Into WORK_DIR:
//   engine.glb            the parts in their places. A mesh has a primitive for each paint, and faces with decals have
//                         the paint `name.decal`. _EDGE is how far a vertex is from the edges, 0 to 1, and _LAMP how
//                         strongly a facet of the ruby shines.
//   paint.json            the numbers of the paints in every scheme, for materials.py
//   studio.json           the cameras, the floor, and the places of the ruby and of its red light
//   atlas.png, air.png    the two sheets of decals (decals.js), larger than on the page
//   source.json           the mark of this engine, which encode.mjs puts beside the finished pictures
import fs from 'node:fs';
import { engineMark } from '../../scripts/lib/home-stills.mjs';
import { aim, compose } from '../../src/home-page/engine/camera.js';
import { CELLS, SHEET, wayTo } from '../../src/home-page/engine/decals.js';
import { FLOOR, OUTLET, PART, RUBY, buildEngine, partMatrices } from '../../src/home-page/engine/engine.js';
import { Mesh, VERTEX, cross, dot } from '../../src/home-page/engine/mesh.js';
import { MATERIAL, SCHEMES, palette } from '../../src/home-page/engine/paint.js';
import { RUBY as RUBY_SHADER, addRuby, facets } from '../../src/home-page/engine/ruby.js';
import { SHADERS } from '../../src/home-page/engine/shaders.js';
import { bytesOf, withPage } from '../lib/browser.mjs';
import { Glb } from '../lib/glb.mjs';
import { work, writeJson } from '../lib/paths.mjs';
import { FIRST_PAINT, VIEWS, sizeOf } from './views.mjs';

const subtract = (a, b) => [a[0] - b[0], a[1] - b[1], a[2] - b[2]];
/** All numbers of a vertex (mesh.js, VERTEX) */
const vertexOf = ({ vertices }, i) => vertices.subarray(i * VERTEX, (i + 1) * VERTEX);

// ---- Paints ----

/** The numbers of a scheme by paint, with the names that materials.py gives them */
function paintsOf(scheme) {
  const { color, coat, inks } = palette(scheme), paints = {};
  for (const [name, id] of Object.entries(MATERIAL)) {
    const [red, green, blue, rough] = color.subarray(id * 4), [clear, wide, flake, deep] = coat.subarray(id * 4);
    paints[name] = { c: [red, green, blue], rough, coat: clear, wide, flake, deep };
  }
  return { ...paints, ink: [[...inks.subarray(0, 3)], [...inks.subarray(3)]] };
}

// ---- Shapes ----

const PAINT_NAMES = Object.fromEntries(Object.entries(MATERIAL).map(([name, id]) => [id, name]));

/** The triangles of a mesh by part and paint, as numbers in the file. Those without an area are left out. */
function groupsOf(file, mesh) {
  const groups = new Map();
  for (let t = 0; t < mesh.indices.length; t += 3) {
    const corners = mesh.indices.subarray(t, t + 3), [a, b, c] = [...corners].map((i) => vertexOf(mesh, i));
    if (Math.hypot(...cross(subtract(b, a), subtract(c, a))) < 1e-12) continue;
    const part = a[10], paint = PAINT_NAMES[a[8]] + (a[6] >= 0 ? '.decal' : ''), key = `${part} ${paint}`;
    if (!groups.has(key)) groups.set(key, { part, paint, own: new Map(), corners: [] });
    const { own, corners: list } = groups.get(key);
    for (const i of corners) {
      if (!own.has(i)) own.set(i, own.size);
      list.push(own.get(i));
    }
  }
  return [...groups.values()].map(({ part, paint, own, corners }) => {
    const take = (from, count) =>
      Float32Array.from([...own.keys()].flatMap((i) => [...vertexOf(mesh, i).subarray(from, from + count)]));
    const attributes = {
      POSITION: file.numbers(take(0, 3), 'VEC3'), NORMAL: file.numbers(take(3, 3), 'VEC3'),
      _EDGE: file.numbers(take(9, 1), 'SCALAR'),
    };
    const indices = file.numbers(Uint32Array.from(corners), 'SCALAR', true);
    return { part, paint, places: take(6, 2), attributes, indices };
  });
}

/** All heads have the words of the first one. This moves them to the drawing of the head k, as stage.js does. */
function withWordsOf(k, places) {
  const { x, y, width, height } = CELLS.face0, [right, down] = wayTo('face0', `face${k}`), moved = places.slice();
  const end = [(x + width + 2) / SHEET, (y + height + 2) / SHEET];
  for (let i = 0; i < moved.length; i += 2) {
    if (moved[i] < 0 || moved[i] >= end[0] || moved[i + 1] >= end[1]) continue;
    moved[i] += right;
    moved[i + 1] += down;
  }
  return moved;
}

/** The faces of the ruby. Light is bent inside it, so corners that meet have to be at the very same place. */
function stoneOf() {
  const mesh = new Mesh(), planes = facets(), corners = [], cornerOf = [], normals = [], lamps = [], indices = [];
  addRuby(mesh, planes, RUBY.radius);
  const data = mesh.data();
  // The facets that shine are in the shader only: shine() of ruby.js.
  const shine = /float shine\(int facet\) \{([^}]*)\}/.exec(RUBY_SHADER)[1];
  const strengths = Object.fromEntries([...shine.matchAll(/facet == (\d+) \? ([\d.]+)/g)].map(([, i, x]) => [i, +x]));
  for (let i = 0; i < data.count; i++) {
    const vertex = vertexOf(data, i), place = [...vertex.subarray(0, 3)], normal = [...vertex.subarray(3, 6)];
    let corner = corners.findIndex((other) => Math.hypot(...subtract(other, place)) < RUBY.radius * 2e-4);
    if (corner < 0) corner = corners.push(place) - 1;
    cornerOf.push(corner);
    normals.push(...normal);
    lamps.push(strengths[planes.findIndex((plane) => dot(plane, normal) > 1 - 1e-6)] ?? 0);
  }
  for (let t = 0; t < data.indices.length; t += 3) {
    const triangle = [...data.indices.subarray(t, t + 3)];
    if (new Set(triangle.map((i) => cornerOf[i])).size === 3) indices.push(...triangle);
  }
  return { places: cornerOf.flatMap((corner) => corners[corner]), normals, lamps, indices };
}

function exportShapes(paints) {
  const file = new Glb('ngx_mruby engine export'), matrices = partMatrices({}), materials = new Map();
  const { body, bank } = buildEngine(), middle = groupsOf(file, body), cylinder = groupsOf(file, bank);
  // Blender takes only the name of a material. The colors are for a viewer of glTF files.
  const materialOf = (name) => {
    if (!materials.has(name)) {
      const { c, rough } = paints[name.split('.')[0]] ?? { c: [0.6, 0.01, 0.03], rough: 0 };
      materials.set(name, file.add('materials', {
        name, doubleSided: true, pbrMetallicRoughness: {
          baseColorFactor: [...c, 1], metallicFactor: name === 'ruby' ? 0 : 1, roughnessFactor: rough,
        },
      }));
    }
    return materials.get(name);
  };
  const meshOf = (name, groups, partId, isWanted, placesOf = (places) => places) => {
    const primitives = groups.filter(({ part, paint }) => part === partId && isWanted(paint))
      .map(({ paint, places, attributes: own, indices }) => {
        const attributes = { ...own };
        if (paint.endsWith('.decal')) attributes.TEXCOORD_0 = file.numbers(placesOf(places), 'VEC2');
        return { attributes, indices, material: materialOf(paint) };
      });
    return file.add('meshes', { name, primitives });
  };
  const put = (name, part, mesh) =>
    file.node({ name, mesh, matrix: [...matrices.subarray(part * 16, (part + 1) * 16)] });

  // Some lamps shine on the frame, on the pipes or on the band of the gold ring only (blender/render.py), so these
  // are things of their own.
  const all = () => true, isFrame = (paint) => paint === 'frame', isPipe = (paint) => paint === 'pipe';
  const isBand = (paint) => paint === 'gold.decal';
  const add = (name, part, isWanted) => put(name, part, meshOf(name, middle, part, isWanted));
  add('body', PART.body, (paint) => !isBand(paint) && !isFrame(paint));
  add('frame', PART.body, isFrame);
  add('ring', PART.body, isBand);
  add('wheel', PART.wheel, all);
  add('rotor', PART.rotor, all);
  for (let k = 0; k < 8; k++) {
    add(`petal-${k}`, PART.petal + k, (paint) => !isFrame(paint));
    add(`frame-petal-${k}`, PART.petal + k, isFrame);
  }
  // The four cylinders share everything but the words on their heads. The moving parts are in the order of engine.js.
  const shared = [
    ...['rod-a', 'rod-b', 'trumpet', 'valve'].map((name, i) => [name, i + 1, all]),
    ['pipe', 0, isPipe], ['frame-bank', 0, isFrame],
  ].map(([name, offset, isWanted]) => ({ name, offset, mesh: meshOf(name, cylinder, PART.bank + offset, isWanted) }));
  for (let k = 0; k < 4; k++) {
    const first = PART.bank + k * PART.stride, isOwn = (paint) => !isPipe(paint) && !isFrame(paint);
    put(`bank-${k}`, first, meshOf(`bank-${k}`, cylinder, PART.bank, isOwn, (places) => withWordsOf(k, places)));
    for (const { name, offset, mesh } of shared) put(`${name}-${k}`, first + offset, mesh);
  }

  const { places, normals, lamps, indices } = stoneOf(), attributes = {
    POSITION: file.numbers(Float32Array.from(places), 'VEC3'), NORMAL: file.numbers(Float32Array.from(normals), 'VEC3'),
    _LAMP: file.numbers(Float32Array.from(lamps), 'SCALAR'),
  };
  const primitive = {
    attributes, indices: file.numbers(Uint32Array.from(indices), 'SCALAR', true), material: materialOf('ruby'),
  };
  const mesh = file.add('meshes', { name: 'gem', primitives: [primitive] });
  file.node({ name: 'gem', translation: [0, 0, RUBY.z], mesh });
  file.write(work('engine.glb'));
}

// ---- The studio ----

// The wall behind the engine. wall() of blender/scene.py is the same formula, so when this one is no longer in the
// shader, change that one as well.
const WALL = /* glsl */`
float wall(vec2 p) {
  float y = p.y + 1.28, up = max(y, 0.0);
  float b = uBand.z * exp(-y * y / (y > 0.0 ? 0.44 : 0.24)) + 0.020 * exp(-up / 1.5) + 0.0035;
  float x = (p.x - uBand.x) / uBand.y;
  return b * mix(0.15, 1.0, exp(-x * x)) + 0.0012;
}`;

function exportStudio() {
  if (!SHADERS.room[1].includes(WALL)) {
    throw new Error('the wall of engine/shaders.js has changed: change wall() of blender/scene.py and WALL here');
  }
  const table = facets()[0][3], front = [0, 0, RUBY.z + table * RUBY.radius]; // of the ruby, where the lens is sharp
  const views = Object.entries(VIEWS).map(([name, { window: [width, height] }]) => {
    const { view, shade, band } = compose(width, height);
    const { eye, forward, right, up, back, lens, shift } = aim(view, 0, width, height);
    const focus = dot(subtract(front, eye), forward);
    return [name, { size: sizeOf(name), shade, band, camera: { eye, right, up, back, lens, shift, focus } }];
  });
  writeJson(work('studio.json'), { floor: FLOOR, outlet: OUTLET, ruby: RUBY, views: Object.fromEntries(views) });
}

// ---- Decals ----

/** The photograph shows the decals from nearer than the page does, so each sheet is drawn `scale` times as large. */
async function exportDecals(scale) {
  const sheets = await withPage((page) => page.evaluate(async (times) => {
    // decals.js knows nothing of this: every canvas is larger than it asks for and scales what it draws.
    const enlarge = ({ prototype }, name, after = () => {}) => {
      const { set } = Object.getOwnPropertyDescriptor(prototype, name);
      Object.defineProperty(prototype, name, {
        set(value) {
          set.call(this, value * times);
          after(this);
        },
      });
    };
    const scaleAgain = (canvas) => canvas.getContext('2d').setTransform(times, 0, 0, times, 0, 0); // after a new size
    for (const name of ['width', 'height']) enlarge(HTMLCanvasElement, name, scaleAgain);
    for (const name of ['shadowBlur', 'shadowOffsetX', 'shadowOffsetY']) enlarge(CanvasRenderingContext2D, name);
    const { drawDecals } = await import('/engine/decals.js'), { sheet, air } = drawDecals();
    return [sheet, air].map((canvas) => canvas.toDataURL('image/png'));
  }, scale));
  ['atlas.png', 'air.png'].forEach((name, i) => fs.writeFileSync(work(name), bytesOf(sheets[i])));
}

export async function exportEngine() {
  const paints = Object.fromEntries(Object.keys(SCHEMES).map((scheme) => [scheme, paintsOf(scheme)]));
  writeJson(work('paint.json'), paints);
  exportShapes(paints[FIRST_PAINT]);
  exportStudio();
  await exportDecals(2);
  // With every digit: check-home.mjs compares the sums to 0.00001.
  fs.writeFileSync(work('source.json'), `${JSON.stringify({ engine: await engineMark() }, null, 2)}\n`);
}

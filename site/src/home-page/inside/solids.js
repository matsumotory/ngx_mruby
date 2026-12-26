// The solid pieces from which set.js puts the inside of the engine together:
// panels, girders, wheels, the fittings of the tubes, and parts that are taken
// from the engine itself. Profiles are written as in engine/mesh.js: [inset
// or radius, height, brightness, rounded].
import { gear } from '../engine/engine.js';
import { TAU, VERTEX, inset, plate, polygon } from '../engine/mesh.js';
import { MATERIAL } from '../engine/paint.js';
import { SURFACE, polar } from './places.js';
import { CELLS, cornersOf } from './sheet.js';

const {
  armor: ARMOR, gold: GOLD, frame: FRAME, silver: SILVER, black: BLACK, rubber: RUBBER,
} = MATERIAL;
const DEGREES = Math.PI / 180;
export const BOTH = [-1, 1];

/** Where some of the numbers of a vertex are (engine/mesh.js, VERTEX) */
export const AT = { y: 1, z: 2, normalY: 4, material: 8, brightness: 9, part: 10, surface: 11 };

/** Runs `change(numbers, at)` for the vertices from the number `first` on; `at` is where their numbers start. */
export function eachVertex(m, first, change) {
  for (let at = first * VERTEX; at < m.numbers.length; at += VERTEX) change(m.numbers, at);
}
/** Runs `make`, and gives all vertices that it adds this surface (places.js, SURFACE). */
export function withSurface(m, surface, make) {
  const first = m.count;
  make(m);
  eachVertex(m, first, (numbers, at) => { numbers[at + AT.surface] = surface; });
}

// ---- From the engine ----

/**
 * Takes over the triangles of a shape of the engine for which keep(material,
 * part, middle) is true, at the place `matrix`. `shade` multiplies their
 * brightness, and `spread` opens the flat painted faces outwards, for the light.
 */
export function takeOver(m, { vertices, indices }, matrix, keep, { shade = 1, spread = 0 } = {}) {
  const taken = new Map(); // from the number of a vertex there to its number here
  m.group(() => {
    m.transform(matrix);
    for (let t = 0; t < indices.length; t += 3) {
      const corners = [indices[t], indices[t + 1], indices[t + 2]], [a, b, c] = corners.map((i) => i * VERTEX);
      const material = vertices[a + AT.material], middle = [0, 1, 2].map((k) =>
        (vertices[a + k] + vertices[b + k] + vertices[c + k]) / 3);
      if (!keep(material, vertices[a + AT.part], middle)) continue;
      m.paint(material);
      m.triangle(...corners.map((i) => {
        if (!taken.has(i)) {
          const at = i * VERTEX, [x, y, z, nx, ny, nz] = vertices.subarray(at, at + 6);
          const isFace = spread && vertices[at + AT.material] === ARMOR && nz > 0.9;
          const normal = isFace ? [x * spread / 0.42, y * spread / 0.42, 1] : [nx, ny, nz];
          taken.set(i, m.vertex([x, y, z], normal, -1, -1, vertices[at + AT.brightness] * shade));
        }
        return taken.get(i);
      }));
    }
  });
}

// ---- Light and shade need corners ----

/**
 * Cuts the triangles of a mesh until no side is longer than `longest`: light
 * and shade are baked for each vertex. Whether a side is cut depends on this
 * side alone, so the triangles at both of its sides stay together. Far out at
 * the left, at the right and below, a side may be four times as long.
 */
export function refine(m, longest) {
  const { numbers } = m, middles = new Map();
  // The vertex in the middle of a side. What cannot be mixed comes from its first end.
  const middleOf = (a, b) => {
    const side = a < b ? a * 4e6 + b : b * 4e6 + a;
    if (!middles.has(side)) {
      const from = a * VERTEX, to = b * VERTEX;
      middles.set(side, numbers.length / VERTEX);
      for (let k = 0; k < VERTEX; k++) {
        const isMixed = k !== AT.material && k < AT.part;
        numbers.push(isMixed ? (numbers[from + k] + numbers[to + k]) / 2 : numbers[from + k]);
      }
    }
    return middles.get(side);
  };
  const isLong = (a, b) => {
    const from = a * VERTEX, to = b * VERTEX;
    const x = numbers[from] + numbers[to], y = numbers[from + AT.y] + numbers[to + AT.y]; // twice the middle
    const square = [0, 1, 2].reduce((sum, k) => sum + (numbers[from + k] - numbers[to + k]) ** 2, 0);
    return square > longest * longest * (x < -3.7 || x > 3.0 || y < -2.9 ? 16 : 1);
  };
  const done = [];
  for (let rest = m.indices; rest.length;) {
    const cut = [];
    for (let t = 0; t < rest.length; t += 3) {
      let [a, b, c] = [rest[t], rest[t + 1], rest[t + 2]], long = [isLong(a, b), isLong(b, c), isLong(c, a)];
      const count = long.filter(Boolean).length;
      if (count === 0) {
        done.push(a, b, c);
        continue;
      }
      if (count === 3) {
        const ab = middleOf(a, b), bc = middleOf(b, c), ca = middleOf(c, a);
        cut.push(a, ab, ca, ab, b, bc, ca, bc, c, ab, bc, ca);
        continue;
      }
      // Turned until the one long side is that from a to b, or the one short side that from c to a
      while (count === 1 ? !long[0] : long[2]) {
        [a, b, c] = [b, c, a];
        long = [long[1], long[2], long[0]];
      }
      const ab = middleOf(a, b);
      if (count === 1) cut.push(a, ab, c, ab, b, c);
      else {
        const bc = middleOf(b, c);
        cut.push(ab, b, bc, a, ab, bc, a, bc, c);
      }
    }
    rest = cut;
  }
  m.indices = done;
  m.count = numbers.length / VERTEX;
}

// ---- Panels ----

/**
 * A panel line along `points` at the height z, `width` wide: two walls and
 * an inked floor. It has the paint of the panel.
 */
function groove(m, points, z, brightness) {
  const width = 0.0052, material = m.material;
  withSurface(m, SURFACE.groove, () => {
    for (let i = 1; i < points.length; i++) {
      const [a, b] = [points[i - 1], points[i]], length = Math.hypot(b[0] - a[0], b[1] - a[1]) || 1;
      const across = [-(b[1] - a[1]) / length, (b[0] - a[0]) / length];
      const strip = (from, to, normal, bright) => m.quad(...[[a, from], [b, from], [b, to], [a, to]].map(([p, side]) =>
        m.vertex([p[0] + across[0] * side * width, p[1] + across[1] * side * width, z], normal, -1, -1, bright)));
      strip(-0.5, -0.2, [across[0] * 0.9, across[1] * 0.9, 1], brightness);
      strip(0.2, 0.5, [-across[0] * 0.9, -across[1] * 0.9, 1], brightness);
      m.paint(BLACK);
      strip(-0.2, 0.2, [0, 0, 1], 0);
      m.paint(material);
    }
  });
}

/**
 * A painted panel of two plates on each other (places.js has the rest of its
 * options): `z` is its height, `crown` how much its face bulges, and
 * `material` its paint. isShade makes it one dark plate with nothing but its
 * lines, for the words of the page in front of it. `surface` is that of the
 * whole panel, but the lower plate of a late one keeps the light on the edges
 * that look up.
 */
export function panel(m, {
  outline, tilt: [tiltX, tiltY] = [0, 0], bolts = [], grooves = [], word, z = 0, crown = 0.26, material = ARMOR,
  isTrimmed = false, isShade = false, surface = 0,
}) {
  const first = m.count, corners = outline.length;
  const middle = outline.reduce(([x, y], p) => [x + p[0] / corners, y + p[1] / corners], [0, 0]);
  const own = (points) => points.map(([x, y]) => [x - middle[0], y - middle[1]]), edge = own(outline);
  m.group(() => {
    m.move(...middle, z).rotateX(tiltX * DEGREES).rotateY(tiltY * DEGREES).paint(material);
    m.slab(edge, -0.085, -0.004, 0.0065, { slope: [0.022, 0.014], grad: 0.03, crown });
    if (isShade) {
      eachVertex(m, first, (numbers, at) => {
        numbers[at + AT.brightness] = numbers[at + AT.normalY] > 0.35 ? 0 : -2; // some light for what looks up
      });
      for (const line of grooves) groove(m, own(line), 0.0030, -9);
      return;
    }
    m.paint(BLACK).loft(inset(edge, 0.040), [[0, -0.010, 0], [0, 0.014, 0]], { top: false });
    m.paint(material).slab(inset(edge, 0.046), 0.004, 0.030, 0.0055, {
      slope: [0.013, 0.008], grad: 0.04, crown: crown * 1.5,
    });
    if (isTrimmed) {
      m.paint(GOLD).loft(inset(edge, 0.0385), [
        [0, -0.006, 0.4], [0, 0.0065, 0.9], [0.0018, 0.0090, 1, 1], [0.0062, 0.0090, 1, 1], [0.0080, 0.0065, 0.9, 1],
        [0.0080, -0.006, 0.3],
      ], { top: false });
    }
    m.paint(material);
    for (const line of grooves) groove(m, own(line), 0.0316, 0.7);
    if (word) {
      const [, , cellWidth, cellHeight] = CELLS[word.name], [u0, v0, u1, v1] = cornersOf(word.name);
      const { height } = word, width = height * (cellWidth / cellHeight);
      const corner = (right, up, u, v) => {
        const x = word.x - middle[0] + right * width / 2, y = word.y - middle[1] + up * height / 2;
        return m.vertex([x, y, 0.0322], [x * crown * 1.5, y * crown * 1.5, 1], u, v);
      };
      withSurface(m, SURFACE.groove, () =>
        m.quad(corner(-1, -1, u0, v0), corner(1, -1, u1, v0), corner(1, 1, u1, v1), corner(-1, 1, u0, v1)));
    }
    const places = inset(edge, 0.082);
    m.paint(GOLD);
    for (const i of bolts) m.bolt(...places[i], 0.030, 0.0165, 0.015, { turn: i * 0.7 });
  });
  if (surface) {
    eachVertex(m, first, (numbers, at) => {
      if (surface === SURFACE.title || numbers[at + AT.normalY] < 0.35 || numbers[at + AT.z] > -0.036) {
        numbers[at + AT.surface] = surface;
      }
    });
  }
}

// ---- The frame behind the panels, and the wheels ----

/** A girder in the direction `angle`, from the distance `from` to `to`: a rim, a hollow, and round holes in it */
export function girder(m, angle, from, to) {
  m.group(() => {
    const length = to - from, z = -0.030;
    m.rotateZ(angle).move((from + to) / 2, 0, 0).paint(FRAME);
    m.loft(plate(length, 0.190, 0.022), [
      [0, z - 0.07, 0.1], [0, z - 0.007, 0.8], [0.007, z, 1, 1], [0.020, z, 1], [0.024, z - 0.004, 0.7, 1],
      [0.028, z - 0.026, 0.3], [0.034, z - 0.032, 0.45, 1],
    ]);
    for (let x = -length / 2 + 0.10; x < length / 2 - 0.05; x += 0.125) {
      m.group(() => {
        m.move(x, 0, z - 0.031);
        m.paint(FRAME).lathe([[0.040, 0, 0.7], [0.036, 0.004, 1, 1], [0.030, 0.003, 0.8], [0.028, -0.004, 0.1, 1]], 22);
        m.paint(BLACK).lathe([[0.029, 0.0006, 0], [0, 0.0006, 0]], 22);
      });
    }
  });
}

/** A gear as on the engine (engine/engine.js), with the circles of a lathe on its front */
export function turnedGear(m, teeth, ...shape) {
  gear(m, teeth, ...shape);
  // The last vertices are those of the front: its outer and its inner edge, with four for each tooth.
  eachVertex(m, m.count - 8 * teeth, (numbers, at) => { numbers[at + AT.surface] = SURFACE.turned; });
}

/** A wheel with six round holes. The part that turns is set before. */
export function wheel(m, [x, y, z, radius, teeth, turn = 0]) {
  m.group(() => {
    m.move(x, y, z).rotateZ(turn).paint(FRAME);
    turnedGear(m, teeth, radius, radius - 0.030, radius - 0.066, -0.05, 0, 0.004, { spread: 0.4 });
    m.lathe([
      [radius - 0.066, 0, 0.5], [radius - 0.070, -0.012, 0.3, 1], [radius * 0.42, -0.012, 0.5],
      [radius * 0.40, 0.006, 0.8, 1], [radius * 0.22, 0.006, 1], [radius * 0.20, -0.02, 0.2],
    ], 60);
    m.paint(BLACK);
    for (let i = 0; i < 6; i++) {
      m.group(() => m.move(...polar(radius * 0.625, i * TAU / 6), -0.0115)
        .lathe([[radius * 0.115, 0, 0], [0, 0, 0]], 20));
    }
    m.paint(SILVER).lathe([
      [radius * 0.16, -0.02, 0.3], [radius * 0.16, 0.030, 1], [radius * 0.13, 0.036, 1, 1], [0, 0.036, 1],
    ], 28);
    m.paint(GOLD).bolt(0, 0, 0.034, radius * 0.075, 0.014);
  });
}

// ---- The fittings of the tubes. Here z goes along the tube. ----

/**
 * The end of a tube at z = `at`: a flange, a gold nut, a black seal and a
 * gold lip. `way` is 1 where the tube starts, and -1 where it ends.
 */
export function fitting(m, way, at) {
  const turned = (material, profile) => {
    const steps = profile.map(([radius, height, ...rest]) => [radius, at + way * height, ...rest]);
    m.paint(material).lathe(way > 0 ? steps : steps.reverse(), 40);
  };
  turned(way > 0 ? FRAME : SILVER, [
    [0.062, 0, 0.2], [0.108, 0.002, 0.7], [0.108, 0.018, 1], [0.103, 0.023, 1, 1], [0.088, 0.024, 0.5],
  ]);
  m.group(() => {
    m.move(0, 0, at).rotateX(way > 0 ? 0 : Math.PI);
    m.paint(GOLD).loft(polygon(6, 0.106, 0.26), [
      [0.006, 0.024, 0.6], [0, 0.030, 1, 1], [0, 0.064, 1], [0.006, 0.070, 1, 1], [0.024, 0.071, 0.5],
    ], { top: false });
  });
  turned(RUBBER, [[0.080, 0.070, 0.2], [0.080, 0.086, 0.8], [0.076, 0.089, 0.9, 1], [0.066, 0.089, 0.3]]);
  turned(GOLD, [
    [0.066, 0.086, 0.3], [0.079, 0.089, 1, 1], [0.081, 0.094, 1, 1], [0.081, 0.112, 1], [0.077, 0.118, 1, 1],
    [0.0625, 0.119, 0.5],
  ]);
}

/** A strap around a tube: a silver band with a gold one in its middle */
export function strap(m) {
  m.paint(SILVER).lathe([
    [0.0635, -0.024, 0.4], [0.0725, -0.022, 1, 1], [0.0725, 0.022, 1], [0.0635, 0.024, 0.4, 1],
  ], 40);
  m.paint(GOLD).lathe([
    [0.0725, -0.006, 0.6], [0.0765, -0.004, 1, 1], [0.0765, 0.004, 1], [0.0725, 0.006, 0.6, 1],
  ], 40);
}

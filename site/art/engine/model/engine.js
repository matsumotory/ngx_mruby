// The shape of the machine: an engine whose four cylinders stand in an X
// around one ruby. One cylinder is built once and drawn four times.
//
// The unit: the ruby has a radius of 0.212, a cylinder with its head reaches
// 1.6 out from the axis, and the floor is 1.585 below the axis. The axis runs
// through the ruby towards the reader (z). On a cylinder x goes across, y
// outwards and z towards the reader.
//
// Most parts are turned or raised profiles. The rows of a profile are those
// of Mesh.lathe, [radius, z, brightness, rounded], or of Mesh.loft, [inset,
// z, brightness, rounded, material] (mesh.js).
import {
  Mesh, M4, TAU, bezier, circle, clamp, counterClockwise, inset, mirrorX, plate, polygon, roundPlate, smooth,
} from './mesh.js';
import { MATERIAL } from './paint.js';
import { BAND_LENGTH, OUTLINES, PETAL, RING, placeOn } from './decals.js';

const {
  armor: ARMOR, gold: GOLD, accent: ACCENT, frame: FRAME, copper: COPPER, silver: SILVER, black: BLACK, trim: TRIM,
  red: RED, rubber: RUBBER, pipe: PIPE,
} = MATERIAL;

// ---- Places ----

export const RUBY = { z: 0.338, radius: 0.212 };
export const FLOOR = -1.585;
/** Where the red light leaves the machine, straight below the ruby */
export const OUTLET = [0, -0.742, 0.06];
/** The directions of the cylinders: upper left, upper right, lower left, lower right */
const CYLINDERS = [135, 45, 225, 315].map((degrees) => degrees * Math.PI / 180);

/**
 * The parts that move by themselves. A vertex names its part, and partMatrices
 * gives each part its place. petal is the first of eight; bank is the first
 * part of the first cylinder, and the next cylinder starts `stride` later.
 */
export const PART = { body: 0, wheel: 1, rotor: 2, petal: 3, bank: 12, stride: 6, count: 36 };
// Of a cylinder, counted from its first part (0: the cylinder itself)
export const TRUMPET = 3;
const ROD = 1, THROTTLE = 4;
/**
 * The pieces of the cylinder itself, which go outwards one after the other
 * when the engine comes apart: `foot` stays, and a `lead` goes from the foot
 * to the head and gets longer. A vertex names its piece.
 */
export const PIECE = { barrel: 0, head: 1, foot: 2, lead: 3, gasket: 4 };

const COVER_TILT = 0.15;                                 // how far the plates of a head lean back
const COVER = [0, 1.165, 0.372], INTAKE = [0, 1.603, 0.045];
const INTAKE_TILT = 0.61;                                // the trumpets lean 35 degrees to the reader
const cylinderMatrix = (k) => M4.rotateZ(CYLINDERS[k] - Math.PI / 2);
const intakeMatrix = M4.multiply(M4.move(...INTAKE), M4.rotateX(INTAKE_TILT - Math.PI / 2));
/** The point on the axis of the intake of cylinder k, `distance` out from its foot */
export const intakePoint = (k, distance) =>
  M4.point(M4.multiply(cylinderMatrix(k), intakeMatrix), [0, 0, distance]);

const BOTH = [-1, 1];
/** Puts `make(x, y)` on a circle, `count` times. */
const aroundCircle = (count, radius, start, make) => {
  for (let i = 0; i < count; i++) {
    const a = (i + start) * TAU / count;
    make(radius * Math.cos(a), radius * Math.sin(a), a);
  }
};

// ---- Shapes that are used more than once ----

/**
 * The teeth of a gear, from z0 to z1, open behind: `outer` and `root` are the
 * radii of the teeth and of the gaps, `inner` that of the hole. `spread`
 * opens the flat front a little to both sides, for the light. `corners` are
 * those of one tooth, in teeth, and `chamfer` makes its edge flat instead of
 * round. The vertices of the flat front come last, eight for each tooth.
 */
export function gear(m, teeth, outer, root, inner, z0, z1, edge, options = {}) {
  const { spread = 0, corners = [-0.40, -0.17, 0.17, 0.40], chamfer = false } = options, count = teeth * 4;
  const angle = (i) => ((Math.floor(i / 4) + corners[i % 4]) * TAU) / teeth;
  const ring = (radius) => Array.from({ length: count }, (_, i) =>
    [radius(i % 4) * Math.cos(angle(i)), radius(i % 4) * Math.sin(angle(i))]);
  const outline = ring((corner) => (corner === 1 || corner === 2 ? outer : root));
  m.loft(outline, [[0, z0, 0.5], [0, z1 - edge, 0.7], [edge, z1, 1, chamfer ? 0 : 1]], {
    top: false, bend: chamfer ? 0.04 : undefined,
  });
  const front = (points, bow, brightness) =>
    points.map(([x, y]) => m.vertex([x, y, z1], [x * bow, y * bow, 1], -1, -1, brightness));
  const outside = front(inset(outline, edge), spread, 0.8), inside = front(ring(() => inner), -spread, 0.5);
  for (let i = 0; i < count; i++) {
    const next = (i + 1) % count;
    m.quad(inside[i], outside[i], outside[next], inside[next]);
  }
}

/**
 * The front of a round plate with `count` round holes: from the radius outer
 * to inner, the holes with the radius `hole` around `center`, `depth` deep.
 */
function plateWithHoles(m, count, outer, inner, center, hole, z, depth, start) {
  const edge = 0.010, half = Math.PI / count, brightness = 0.9;
  for (let s = 0; s < count; s++) {
    // One sector: rays from the middle of its hole to the sides of the sector
    const middle = start + s * TAU / count, c = [center * Math.cos(middle), center * Math.sin(middle)];
    const reach = (angle) => {
      let nearest = 9;
      const d = [Math.cos(angle), Math.sin(angle)];
      const hit = (distance) => { if (distance > 1e-6 && distance < nearest) nearest = distance; };
      for (const radius of [outer, inner]) {
        const b = c[0] * d[0] + c[1] * d[1], root = b * b - (center * center - radius * radius);
        if (root < 0) continue;
        hit(-b + Math.sqrt(root));
        if (radius === inner) hit(-b - Math.sqrt(root));
      }
      for (const side of [middle - half, middle + half]) {
        const nx = -Math.sin(side), ny = Math.cos(side);
        hit(-(c[0] * nx + c[1] * ny) / (d[0] * nx + d[1] * ny));
      }
      return [c[0] + d[0] * nearest, c[1] + d[1] * nearest];
    };
    // 28 even rays, and one to each corner of the sector
    const corners = [[outer, -half], [outer, half], [inner, half], [inner, -half]].map(([radius, side]) =>
      Math.atan2(radius * Math.sin(middle + side) - c[1], radius * Math.cos(middle + side) - c[0]));
    const rays = [...Array.from({ length: 28 }, (_, i) => -Math.PI + i * TAU / 28), ...corners]
      .sort((a, b) => a - b).filter((a, i, all) => !i || a - all[i - 1] > 1e-3);
    const ring = (radius, depthZ, normal) => rays.map((a) => m.vertex(
      [c[0] + radius * Math.cos(a), c[1] + radius * Math.sin(a), depthZ], normal(a), -1, -1, brightness));
    const up = () => [0, 0, 1], inwards = (a) => [-Math.cos(a), -Math.sin(a), 0];
    const sides = rays.map((a) => m.vertex([...reach(a), z], [0, 0, 1], -1, -1, 0.35));
    const mouth = ring(hole + edge, z, up), bevel = ring(hole, z - edge, inwards);
    const wall = ring(hole, z - edge, inwards), foot = ring(hole, z - depth, inwards);
    rays.forEach((_, i) => {
      const next = (i + 1) % rays.length;
      m.quad(mouth[i], sides[i], sides[next], mouth[next]);
      m.quad(bevel[i], mouth[i], mouth[next], bevel[next]);
      m.quad(foot[i], wall[i], wall[next], foot[next]);
    });
  }
}

/** A polygon with round corners, four points each: [x, y, and the way outwards there] */
function roundCorners(points, radius) {
  const count = points.length, steps = 3;
  return points.flatMap((p, i) => {
    const wayTo = (q) => {
      const length = Math.hypot(q[0] - p[0], q[1] - p[1]);
      return [(q[0] - p[0]) / length, (q[1] - p[1]) / length, length];
    };
    const a = wayTo(points[(i + count - 1) % count]), b = wayTo(points[(i + 1) % count]);
    const half = Math.acos(clamp(a[0] * b[0] + a[1] * b[1], -1, 1)) / 2;
    // The arc starts `from` the corner, but leaves a part of each side straight.
    const from = Math.min(radius / Math.tan(half), a[2] * 0.45, b[2] * 0.45), r = from * Math.tan(half);
    const x = a[0] + b[0], y = a[1] + b[1], length = Math.hypot(x, y);
    const center = [p[0] + x / length * r / Math.sin(half), p[1] + y / length * r / Math.sin(half)];
    const angleTo = (way) => Math.atan2(p[1] + way[1] * from - center[1], p[0] + way[0] * from - center[0]);
    const start = angleTo(a);
    let turn = angleTo(b) - start;
    while (turn < 0) turn += TAU;
    return Array.from({ length: steps + 1 }, (_, k) => {
      const angle = start + turn * k / steps, c = Math.cos(angle), s = Math.sin(angle);
      return [center[0] + r * c, center[1] + r * s, c, s];
    });
  });
}

/**
 * A pocket in one cell of a ribbed plate: the polygon `cell` keeps a rib along
 * its edge, `rib` wide and at the height `top`, and has a round hollow down to
 * `floor` inside. The next cell starts where this one ends, without a gap.
 */
function pocket(m, cell, rib, radius, top, floor) {
  const outline = counterClockwise(cell), sides = outline.length, perSide = 4, count = sides * perSide;
  const up = () => [0, 0, 1], inwards = (z) => (p) => [-p[2], -p[3], z];
  const ring = (distance, z, normal, brightness) =>
    roundCorners(inset(outline, distance), Math.max(0.003, radius - (distance - rib) * 0.7))
      .map((p) => m.vertex([p[0], p[1], z], normal(p), -1, -1, brightness));
  const join = (outer, inner) => {
    for (let i = 0; i < count; i++) {
      const next = (i + 1) % count;
      m.quad(outer[i], outer[next], inner[next], inner[i]);
    }
  };
  // The top of the rib, from the corners of the cell to the round edge
  m.paint(FRAME);
  const corners = outline.map((p) => m.vertex([p[0], p[1], top], [0, 0, 1], -1, -1, 0.9));
  const mouth = ring(rib, top, up, 1);
  for (let i = 0; i < sides; i++) {
    const next = (i + 1) % sides, first = i * perSide, last = first + perSide - 1;
    for (let k = first; k < last; k++) m.triangle(corners[i], mouth[k + 1], mouth[k]);
    m.quad(corners[i], corners[next], mouth[next * perSide], mouth[last]);
  }
  // Its edge, its side, and the floor, which gets brighter inwards
  const edge = 0.0032, foot = rib + 0.0050;
  join(ring(rib, top, inwards(1), 1), ring(rib + edge, top - edge, inwards(1), 0.8));
  join(ring(rib + edge, top - edge, inwards(0.1), 0.7), ring(foot, floor, inwards(0.1), 0.05));
  m.paint(BLACK);
  const outer = ring(foot, floor, up, 0.05), inner = ring(rib + 0.0170, floor, up, 0.7);
  join(outer, inner);
  const middle = [0, 1].map((axis) => outline.reduce((sum, p) => sum + p[axis], 0) / sides);
  const center = m.vertex([...middle, floor], [0, 0, 1], -1, -1, 1);
  for (let i = 0; i < count; i++) m.triangle(center, inner[i], inner[(i + 1) % count]);
}

// ---- One cylinder ----

// Sixteen thin fins, wider towards the head, on a foot with four bolts
function barrel(m) {
  m.paint(FRAME).group(() => {
    const half = 0.311, count = 16, first = 0.622, step = (1.128 - first) / count, thick = 0.0118, edge = 0.0045;
    const width = (y) => 0.236 + (0.301 - 0.236) * clamp((y - 0.62) / 0.5);
    const profile = [[half - 0.170, 0.590, 0.1]];
    m.upright();
    m.loft(roundPlate(0.545, 0.515, 0.10, 4), [
      [0, 0.545, 0.2], [0, 0.588, 1], [0.008, 0.597, 1, 1], [0.06, 0.597, 0.5],
    ], { top: false });
    for (let i = 0; i < count; i++) {
      const y = first + i * step, tip = half - width(y), root = tip + 0.078;
      profile.push(
        [root, y, 0], [tip + edge, y, 0.8], [tip, y + edge, 1, 1, SILVER],
        [tip, y + thick - edge, 1, 0, SILVER], [tip + edge, y + thick, 1, 1, SILVER], [root, y + thick, 0],
      );
    }
    profile.push([half - 0.225, 1.136, 0]);
    m.loft(roundPlate(0.622, 0.606, 0.205, 6), profile, { top: false });
  });
  m.paint(SILVER);
  for (const side of BOTH) {
    for (const z of [0.196, -0.196]) {
      m.group(() => m.move(side * 0.215, 0, z).upright().bolt(0, 0, 0.597, 0.021, 0.018));
    }
  }
}

// What shows in the gaps when the engine comes apart: a copper sleeve and
// four long bolts, which stay, and the copper gasket of the head
function core(m) {
  m.piece(PIECE.foot).group(() => {
    m.upright();
    m.paint(COPPER).lathe([[0.150, 0.56, 0.4], [0.150, 0.80, 0.8]], 24);
    m.paint(SILVER);
    for (const x of [-0.150, 0.150]) {
      for (const z of [-0.150, 0.150]) {
        m.group(() => m.move(x, z, 0).lathe([[0.0125, 0.56, 0.6], [0.0125, 1.30, 0.8]], 8));
      }
    }
  });
  m.piece(PIECE.gasket).group(() => {
    m.move(0, 0, -0.035).upright();
    m.paint(COPPER).loft(roundPlate(0.612, 0.552, 0.10, 3), [
      [0, 1.1225, 0.7], [0, 1.1325, 1], [0.012, 1.1325, 0.9],
    ], { top: false, bottom: true });
  });
}

// The head: a core with seven fins, a lid, and a gold line under the lid
function head(m) {
  m.paint(FRAME).group(() => {
    m.move(0, 0, -0.035).upright();
    m.loft(roundPlate(0.66, 0.60, 0.10, 4), [
      [0.03, 1.118, 0.2], [0, 1.140, 0.7], [0, 1.166, 1], [0.006, 1.172, 1, 1], [0.10, 1.172, 0.2],
    ], { top: false });
    const profile = [[0.12, 1.170, 0]];
    for (let i = 0; i < 7; i++) {
      const y = 1.196 + i * 0.050;
      profile.push(
        [0.085, y, 0], [0.005, y, 0.8], [0, y + 0.005, 1, 1, SILVER],
        [0, y + 0.011, 1, 0, SILVER], [0.005, y + 0.016, 1, 1, SILVER], [0.085, y + 0.016, 0],
      );
    }
    profile.push([0.085, 1.556, 0]);
    m.loft(roundPlate(0.768, 0.592, 0.085, 4), profile, { top: false });
    m.loft(roundPlate(0.838, 0.612, 0.09, 4), [
      [0.02, 1.548, 0.2], [0, 1.566, 0.6], [0, 1.594, 1], [0.008, 1.602, 1, 1], [0.05, 1.602, 0.4],
    ]);
  });
  m.paint(GOLD).group(() => {
    m.move(0, 0, -0.035).upright().loft(roundPlate(0.850, 0.624, 0.095, 4), [
      [0.01, 1.572, 0.6], [0, 1.575, 1, 1], [0, 1.581, 1], [0.01, 1.584, 1, 1],
    ], { top: false });
  });
}

// The two painted plates in front of the head, with a real gap between them,
// and below them the piece that takes the push rods
function frontPlates(m) {
  m.group(() => {
    m.move(...COVER).rotateX(-COVER_TILT);
    m.paint(ARMOR).slab(OUTLINES.front, -0.034, 0.012, 0.006, {
      slope: [0.026, 0.016], grad: 0.04, uv: placeOn('front'), crown: 0.22, cy: 0.24, bottom: true,
    });
    m.paint(BLACK).loft(inset(OUTLINES.face, 0.022), [[0, 0.004, 0], [0, 0.034, 0]], { top: false });
    m.paint(ARMOR).slab(OUTLINES.face, 0.022, 0.054, 0.0055, {
      slope: [0.014, 0.009], grad: 0.05, uv: placeOn('face0'), crown: 0.34, cy: 0.24, bottom: true,
    });
    m.paint(GOLD);
    for (const side of BOTH) {
      m.bolt(side * 0.366, 0.352, 0.012, 0.0185, 0.016, { turn: 0.2 });
      m.bolt(side * 0.290, 0.112, 0.010, 0.0155, 0.014, { turn: 0.2 });
    }
    for (const side of BOTH) m.socketScrew(side * 0.300, 0.3745, 0.0545, 0.0125, 0.008);
    m.paint(BLACK).slab(plate(0.392, 0.050, 0.014), -0.03, 0.022, 0.006, { grad: 0.012 });
    m.paint(GOLD).slab(plate(0.30, 0.010, 0.002), 0.02, 0.026, 0.002, { grad: 0.002 });
  });
}

// The plates at the two sides of the head. They open outwards. Here z points
// out of the plate, and x towards the reader or away from them.
function cheeks(m) {
  for (const side of BOTH) {
    m.group(() => {
      const isRight = side > 0, outline = isRight ? mirrorX(OUTLINES.cheek) : OUTLINES.cheek;
      const place = placeOn(isRight ? 'cheek1' : 'cheek0');
      m.move(side * 0.402, 1.128, -0.030).rotateZ(-side * 0.040);
      m.rotateY(side * Math.PI / 2);
      m.paint(ARMOR).slab(outline, 0, 0.034, 0.006, {
        slope: [0.020, 0.012], grad: 0.06, uv: isRight ? (x, y) => place(-x, y) : place, crown: 0.18, cy: 0.2,
        bottom: true,
      });
      m.paint(BLACK).loft(inset(outline, 0.05), [[0, -0.05, 0], [0, 0.004, 0]], { top: false });
      m.paint(GOLD);
      for (const [x, y] of [[0.235, 0.395], [-0.262, 0.395], [0.238, 0.020]]) {
        m.bolt((isRight ? -1 : 1) * x, y, 0.026, 0.0165, 0.014);
      }
    });
  }
}

function rockerCovers(m) {
  for (const side of BOTH) {
    m.group(() => {
      m.move(side * 0.268, 1.602, -0.045).upright().rotateZ(Math.PI);
      m.paint(FRAME).loft(inset(OUTLINES.rocker, -0.012), [
        [0, 0, 0.3], [0, 0.018, 1], [0.005, 0.023, 1, 1], [0.03, 0.023, 0.4],
      ], { top: false });
      m.paint(TRIM).loft(OUTLINES.rocker, [
        [0, 0.028, 0.1], [0, 0.074, 0.8], [0.004, 0.079, 0.9, 1], [0.012, 0.079, 0.3], [0.012, 0.085, 0.1],
        [0.004, 0.085, 0.3], [0, 0.089, 0.9, 1], [0, 0.112, 0.7], [0.005, 0.118, 0.8, 1], [0.022, 0.136, 1],
        [0.038, 0.150, 0.6], [0.046, 0.153, 0.5, 1], [0.082, 0.153, 1],
      ], { uv: placeOn(side > 0 ? 'rocker1' : 'rocker0'), crown: 0.8, bottom: true });
      m.paint(GOLD);
      m.bolt(0, 0.0, 0.153, 0.026, 0.022);
      for (const [x, y] of [[-0.118, -0.262], [0.118, -0.262]]) m.bolt(x, y, 0.022, 0.0135, 0.014);
    });
  }
}

// Two leads from the ring around the crankcase to the lower corners of the
// head, each with its plug and its socket
function ignitionLeads(m) {
  for (const side of BOTH) {
    const from = [side * 0.188, 0.622, 0.300], to = [side * 0.300, 1.182, 0.352];
    m.piece(PIECE.lead).paint(RUBBER);
    m.tube(bezier(from, [side * 0.300, 0.735, 0.455], [side * 0.470, 1.000, 0.600], to, 22), 0.0155, 9);
    m.piece(PIECE.head).group(() => {
      m.move(side * 0.300, 1.196, 0.330).rotateX(-0.62).rotateY(side * 0.30);
      m.paint(SILVER).loft(polygon(6, 0.034, 0.2), [[0, -0.075, 0.4], [0, -0.030, 1], [0.005, -0.025, 1, 1]]);
      m.paint(RUBBER).lathe([
        [0.0265, -0.03, 0.4], [0.0265, 0.010, 1], [0.0230, 0.022, 1, 1], [0.0190, 0.052, 1],
        [0.0155, 0.060, 1, 1], [0, 0.060, 1],
      ], 14);
    });
    m.group(() => {
      m.piece(PIECE.foot).move(side * 0.176, 0.606, 0.288).rotateX(-0.70).rotateY(side * 0.35);
      m.paint(GOLD).lathe([
        [0.025, -0.02, 0.5], [0.025, 0.014, 1], [0.021, 0.020, 1, 1], [0.0185, 0.034, 1], [0.0165, 0.038, 1, 1],
      ], 14);
    });
  }
}

// Two gold rods in silver sleeves. They move, their seats do not.
function pushRods(m) {
  BOTH.forEach((side, i) => m.group(() => {
    const from = [side * 0.080, 0.585, 0.338], to = [side * 0.128, 1.172, 0.374];
    const dx = to[0] - from[0], dy = to[1] - from[1], dz = to[2] - from[2], length = Math.hypot(dx, dy, dz);
    m.move(...from).rotateX(-Math.PI / 2 + Math.atan2(dz, dy)).rotateY(Math.asin(dx / length));
    m.part(PART.bank + ROD + i);
    m.paint(GOLD).lathe([[0.0165, -0.02, 0.5], [0.0165, length + 0.012, 1]], 14);
    m.paint(SILVER).lathe([
      [0.0165, 0.085, 0.5], [0.0225, 0.089, 1, 1], [0.0225, 0.225, 1], [0.0195, 0.231, 1, 1], [0.0165, 0.236, 0.5],
    ], 14);
    m.lathe([
      [0.0165, length - 0.115, 0.5], [0.0225, length - 0.111, 1, 1], [0.0225, length - 0.055, 1],
      [0.0165, length - 0.050, 0.5, 1],
    ], 14);
    m.part(PART.bank).piece(PIECE.foot);
    m.paint(FRAME).loft(polygon(6, 0.036, 0.5), [
      [0, -0.035, 0.3], [0, 0.030, 1], [0.006, 0.036, 1, 1], [0.017, 0.036, 0.3],
    ], { top: false });
    m.paint(GOLD).lathe([[0.0265, 0.034, 0.4], [0.0265, 0.054, 1], [0.0225, 0.060, 1, 1], [0.0165, 0.060, 0.2]], 14);
    m.piece(PIECE.head);
    m.loft(polygon(6, 0.030, 0.1), [[0, length - 0.040, 0.7], [0, length - 0.012, 1]], { top: false });
    m.lathe([[0.030, length - 0.012, 1], [0.0165, length - 0.012, 0.4]], 12);
  }));
}

// The intake: a flange, a ring in the accent color, and a trumpet that is
// silver outside and copper inside, with a throttle in it
function intake(m) {
  m.group(() => {
    m.transform(intakeMatrix);
    m.paint(FRAME).lathe([[0.128, -0.10, 0.2], [0.128, 0.010, 1], [0.122, 0.016, 1, 1], [0.10, 0.016, 0.3]], 32);
    m.paint(SILVER).lathe([[0.104, 0.016, 0.4], [0.104, 0.060, 1], [0.098, 0.066, 1, 1], [0.09, 0.066, 0.3]], 32);
    m.paint(ACCENT).lathe([
      [0.092, 0.074, 0.3], [0.107, 0.078, 1, 1], [0.110, 0.084, 1, 1], [0.110, 0.112, 1], [0.106, 0.118, 1, 1],
      [0.090, 0.121, 0.4, 1],
    ], 36);

    // The trumpet and the throttle move: they have the axis of the intake as
    // their own. A short pipe opens along an ellipse and ends in a round lip.
    m.part(PART.bank + TRUMPET);
    m.matrix = M4.identity();
    const throat = 0.084, opens = 0.148;             // the radius of the pipe, and where it starts to open
    const lip = 0.127, lipZ = 0.236, thick = 0.0205; // the lip: its middle and its radius
    const across = lip - throat, deep = lipZ + thick - opens, degree = Math.PI / 180;
    const bell = (degrees, wall) => { // a point of the opening, `wall` outside its inner face
      const c = Math.cos(degrees * degree), s = Math.sin(degrees * degree), length = Math.hypot(deep * c, across * s);
      return [lip - across * c + wall * deep * c / length, opens + deep * s - wall * across * s / length];
    };
    m.paint(SILVER).lathe([
      [0.094, 0.060, 0.3], [0.094, 0.126, 0.8], [0.098, 0.129, 1, 1], [0.098, 0.139, 1], [0.094, 0.142, 1, 1],
      [0.094, opens, 0.7],
      ...[12, 24, 36, 47].map((degrees) => [...bell(degrees, 0.010), 1, 1]),
      ...Array.from({ length: 11 }, (_, i) => {
        const a = (-150 + i * 24) * degree;
        return [lip + thick * Math.cos(a), lipZ + thick * Math.sin(a), 1, 1];
      }),
    ], 40);
    m.paint(COPPER).lathe([
      [lip, lipZ + thick, 1],
      ...[78, 66, 54, 42, 30, 18, 6].map((degrees) => [...bell(degrees, 0), 0.35 + 0.65 * degrees / 90, 1]),
      [throat, opens - 0.01, 0.35, 1], [throat, 0.03, 0.05], [throat, -0.06, 0], [0, -0.06, 0],
    ], 40);
    m.part(PART.bank + THROTTLE);
    m.paint(GOLD).loft(circle(0.0785, 26), [[0, -0.003, 0.5], [0, 0.003, 1]], { bottom: true });
    m.paint(SILVER).group(() => {
      const shaft = [[0.007, -0.078, 0.6], [0.007, 0.078, 0.6]];
      m.rotateY(Math.PI / 2).lathe(shaft, 8);
      m.lathe(shaft, 8);
    });
  });
}

// A copper pipe that runs back behind the engine
function exhaust(m) {
  m.piece(PIECE.lead).paint(PIPE).tube(
    bezier([0.30, 1.36, -0.16], [0.74, 1.42, -0.20], [0.98, 0.78, -0.40], [0.72, 0.06, -0.44], 26), 0.039, 14);
  m.piece(PIECE.head).paint(SILVER).group(() => m.move(0.44, 1.365, -0.172).rotateY(Math.PI / 2 + 0.1).lathe([
    [0.044, -0.012, 0.4], [0.058, -0.010, 1, 1], [0.058, 0.010, 1], [0.044, 0.012, 0.4, 1],
  ], 18));
}

function cylinder(m) {
  m.part(PART.bank).piece(PIECE.barrel);
  barrel(m);
  core(m);
  m.piece(PIECE.head);
  head(m);
  frontPlates(m);
  cheeks(m);
  rockerCovers(m);
  ignitionLeads(m);
  pushRods(m);
  intake(m);
  exhaust(m);
}

// ---- The middle ----

function crankcase(m) {
  m.paint(FRAME).group(() => {
    m.move(0, 0, -0.46).loft(polygon(8, 0.655, Math.PI / 8), [
      [0.05, 0, 0.2], [0, 0.05, 0.4], [0, 0.300, 1], [0.008, 0.308, 1, 1], [0.020, 0.308, 0.3], [0.020, 0.322, 0.1],
      [0.010, 0.330, 1, 1], [0.010, 0.560, 1], [0.045, 0.600, 1], [0.052, 0.605, 1, 1], [0.12, 0.605, 0.4],
    ], { top: false, bottom: true });
  });
  m.lathe([
    [0.602, 0.13, 0.2], [0.602, 0.226, 1], [0.592, 0.238, 1, 1], [0.566, 0.238, 0.6], [0.566, 0.276, 0.8],
    [0.558, 0.285, 1, 1], [0.535, 0.285, 0.3], [0.535, 0.250, 0],
  ], 96);
  // The screws of the front ring, where no cylinder covers them
  m.paint(SILVER);
  aroundCircle(24, 0.584, 0.5, (x, y, angle) => {
    const toCylinder = Math.abs(((angle / (TAU / 4) + 0.5) % 1) - 0.5);
    if (toCylinder < 0.40) m.socketScrew(x, y, 0.238, 0.0125, 0.012, 12);
  });
  // The ring where the ignition leads meet
  m.paint(COPPER).lathe(Array.from({ length: 9 }, (_, i) => {
    const a = -Math.PI / 2 + i * TAU / 8;
    return [0.648 + 0.0175 * Math.cos(a), 0.284 + 0.0175 * Math.sin(a), 1, 1];
  }), 96);
  m.paint(SILVER);
  for (let i = 0; i < 4; i++) {
    m.group(() => m.rotateZ(i * TAU / 4).move(0.648, 0, 0.284).rotateX(Math.PI / 2).lathe([
      [0.0175, -0.022, 0.5], [0.0245, -0.019, 1, 1], [0.0245, 0.019, 1], [0.0175, 0.022, 0.5, 1],
    ], 14));
  }
}

// Inspection covers at the two sides, and the oil filler on top
function covers(m) {
  for (const angle of [0, Math.PI]) {
    m.group(() => {
      m.rotateZ(angle - Math.PI / 2).move(0, 0.600, -0.05).upright();
      m.paint(TRIM).slab(plate(0.30, 0.34, 0.06), 0, 0.034, 0.006, { slope: [0.02, 0.014], grad: 0.06, crown: 0.3 });
      m.paint(GOLD);
      for (const x of [-0.115, 0.115]) for (const y of [-0.13, 0.13]) m.bolt(x, y, 0.028, 0.015, 0.012);
      m.paint(SILVER).lathe([
        [0.052, 0.030, 0.3], [0.052, 0.062, 1], [0.046, 0.069, 1, 1], [0.030, 0.069, 1], [0.026, 0.060, 0.3, 1],
        [0, 0.060, 0.3],
      ], 24);
    });
  }
  m.group(() => {
    m.rotateZ(0).move(0, 0.600, -0.05).upright();
    m.paint(FRAME).lathe([
      [0.120, 0, 0.3], [0.120, 0.030, 1], [0.112, 0.038, 1, 1], [0.074, 0.038, 0.4], [0.074, 0.075, 0.7],
      [0.066, 0.075, 0.5],
    ], 32);
    m.paint(SILVER).lathe([
      [0.066, 0.070, 0.4], [0.082, 0.074, 1, 1], [0.082, 0.106, 1], [0.074, 0.114, 1, 1], [0.050, 0.114, 1],
      [0.045, 0.106, 0.4, 1], [0, 0.106, 0.4],
    ], 32);
    m.paint(GOLD);
    aroundCircle(6, 0.098, 0, (x, y) => m.bolt(x, y, 0.038, 0.0105, 0.010));
  });
}

// The nozzle of the red light, straight down: a red cup with a gold lip
function outlet(m) {
  m.group(() => {
    m.move(0, -0.592, OUTLET[2]).rotateX(Math.PI / 2);
    m.paint(FRAME).lathe([
      [0.150, 0, 0.2], [0.150, 0.030, 1], [0.140, 0.040, 1, 1], [0.108, 0.040, 0.3], [0.108, 0.080, 0.8],
    ], 40);
    m.paint(GOLD).lathe([
      [0.100, 0.070, 0.3], [0.119, 0.076, 1, 1], [0.119, 0.098, 1], [0.110, 0.106, 1, 1], [0.084, 0.106, 0.6],
    ], 40);
    m.paint(RED).lathe([
      [0.086, 0.102, 0.2], [0.097, 0.112, 0.8, 1], [0.0995, 0.122, 1, 1], [0.0960, 0.134, 1],
      [0.0905, 0.139, 0.5, 1], [0.0890, 0.1405, 0.3], [0.0865, 0.142, 0.9, 1], [0.0790, 0.1535, 1],
      [0.0710, 0.1575, 1, 1], [0.0640, 0.1565, 0.9, 1],
    ], 40);
    m.paint(GOLD).lathe([
      [0.0640, 0.1560, 0.4], [0.0610, 0.1590, 1, 1], [0.0555, 0.1590, 1, 1], [0.0520, 0.1550, 0.6, 1],
    ], 32);
    m.paint(BLACK).lathe([[0.0520, 0.156, 0.4], [0.0440, 0.140, 0.3], [0.034, 0.02, 0], [0, 0.02, 0]], 28);
    m.paint(GOLD);
    aroundCircle(6, 0.127, 0.5, (x, y) => m.bolt(x, y, 0.040, 0.0105, 0.010));
  });
}

// What the petals cover: the dial, the seat of the ruby, the gold ring and
// eight claws
function seat(m) {
  m.paint(ARMOR).lathe([
    [0.530, 0.246, 0.3], [0.500, 0.252, 1], [0.388, 0.252, 1], [0.382, 0.246, 0.3, 1], [0.290, 0.246, 0],
  ], 96, { uv: placeOn('dial') });
  m.paint(BLACK).lathe([[0.3262, 0.240, 0], [0.3262, 0.390, 0.5], [0.3200, 0.396, 1, 1]], 72);

  // The words are unrolled on the sheet of decals. The band starts at nine
  // o'clock and goes around clockwise.
  const { radius, z } = RUBY, segments = 120, middle = RING.words.radius * radius, place = placeOn('band');
  const profile = (steps) => steps.map(([r, height, brightness, rounded]) =>
    [r * radius, z + height * radius, brightness, rounded]);
  const unrolled = (x, y, isEnd) => {
    let angle = Math.atan2(-y, -x);
    if (angle < -1e-6) angle += TAU;
    if (isEnd) angle = TAU;
    return place((1 - angle / TAU) * BAND_LENGTH, Math.hypot(x, y) - middle);
  };
  m.paint(GOLD).lathe(profile(RING.rim), segments);
  m.lathe(profile(RING.band), segments, { start: Math.PI, seam: true, uv: unrolled });
  m.lathe(profile(RING.lip), segments);
  m.paint(BLACK).lathe([[0.232, 0.392, 0.2], [0.224, 0.330, 0.05], [0.224, 0.240, 0]], 72);
  m.paint(GOLD);
  for (let i = 0; i < 8; i++) {
    m.group(() => m.rotateZ((i + 0.5) * TAU / 8).move(0.2175, 0, 0.386).rotateY(-0.35).lathe([
      [0.0125, -0.03, 0.4], [0.0125, 0.004, 1], [0.0105, 0.010, 1, 1], [0.006, 0.0135, 1, 1], [0, 0.0145, 1, 1],
    ], 12));
  }
}

// One of the eight petals of the cover, from its hinge at the origin
function petal(m, k) {
  m.group(() => {
    m.part(PART.petal + k);
    m.paint(ARMOR).slab(OUTLINES.petal, -0.024, 0, 0.0048, {
      slope: [0.0085, 0.0055], grad: 0.03, uv: placeOn('petal' + k), crown: 0.55, cy: -0.13,
    });
    m.paint(GOLD);
    for (const side of BOTH) m.socketScrew(side * 0.150, -0.036, 0.0008, 0.0105, 0.0085, 12);
    petalBack(m);
    // The hinge: a gold bearing between two silver seats
    m.group(() => {
      m.move(0, 0.004, -0.020).rotateY(Math.PI / 2);
      m.paint(GOLD).lathe([
        [0.0105, -0.034, 0.4], [0.0150, -0.0315, 1, 1], [0.0150, 0.0315, 1], [0.0105, 0.034, 0.4, 1],
      ], 14);
      m.paint(SILVER);
      for (const side of BOTH) {
        const z = side * 0.058;
        m.lathe([
          [0.008, z - 0.022, 0.4], [0.0125, z - 0.0195, 1, 1], [0.0125, z + 0.0195, 1], [0.008, z + 0.022, 0.4, 1],
        ], 12);
      }
    });
  });
}

// The back of a petal, which shows when it is open: a folded edge, thick
// ribs that cross in a hub, five pockets between them, and bolts
function petalBack(m) {
  m.group(() => {
    m.move(0, 0, -0.024).rotateY(Math.PI);
    m.paint(FRAME).loft(OUTLINES.petal, [
      [0, 0, 0.5], [0, 0.0095, 1], [0.0030, 0.0125, 1, 1], [0.0105, 0.0125, 1], [0.0135, 0.0095, 1, 1],
      [0.0148, 0.002, 0.3],
    ], { top: false });

    // The six corners of the petal inside its edge, and the middles of the
    // three sides where a rib ends
    const [a, b, c, d, e, f] = counterClockwise(inset(OUTLINES.petal, 0.0125)), hub = [0, -0.108];
    const halfway = (p, q) => [(p[0] + q[0]) / 2, (p[1] + q[1]) / 2];
    const right = halfway(c, d), left = halfway(e, f), end = halfway(d, e);
    for (const cell of [
      [a, b, hub], [b, c, right, hub], [right, d, end, hub], [end, e, left, hub], [left, f, a, hub],
    ]) pocket(m, cell, 0.0118, 0.0110, 0.0062, -0.0150);

    m.paint(FRAME).group(() => m.move(hub[0], hub[1], 0).lathe([
      [0.0360, 0.000, 0.2], [0.0360, 0.0095, 1], [0.0335, 0.0120, 1, 1], [0.0235, 0.0120, 0.9],
      [0.0215, 0.0100, 0.4, 1], [0.0, 0.0100, 0.5],
    ], 22));
    m.paint(GOLD).bolt(hub[0], hub[1], 0.0100, 0.0140, 0.0115, { washer: 1.3 });
    for (const [x, y] of [[0.172, -0.026], [-0.172, -0.026], [0.111, -0.206], [-0.111, -0.206]]) {
      m.paint(FRAME).group(() =>
        m.move(x, y, 0).lathe([[0.0190, 0, 0.3], [0.0190, 0.0125, 1], [0.0170, 0.0145, 1, 1], [0, 0.0145, 0.7]], 12));
      m.paint(GOLD).bolt(x, y, 0.0135, 0.0098, 0.0080, { washer: 0 });
    }
  });
}

// The copper gear between the dial and the gold ring
function rotor(m) {
  m.part(PART.rotor);
  m.paint(COPPER);
  gear(m, 48, 0.379, 0.366, 0.329, 0.250, 0.272, 0.003, { spread: 0.55 });
  m.paint(SILVER);
  aroundCircle(8, 0.3475, 0.5, (x, y) => m.socketScrew(x, y, 0.272, 0.0085, 0.006));
}

// The large wheel behind the engine: teeth, grooves, a silver ring, and a
// plate with twelve holes
function flywheel(m) {
  m.part(PART.wheel);
  m.group(() => {
    m.move(0, 0, -0.60);
    m.paint(FRAME);
    gear(m, 104, 1.149, 1.096, 1.078, -0.06, 0.055, 0.0125, {
      spread: 0.10, corners: [-0.445, -0.235, 0.235, 0.445], chamfer: true,
    });
    m.lathe([
      [1.078, 0.055, 0.7], [1.075, 0.050, 0.3, 1], [1.066, 0.050, 0.2], [1.063, 0.055, 0.8, 1], [1.046, 0.055, 1],
      [1.043, 0.051, 0.3, 1], [1.036, 0.051, 0.2], [1.033, 0.055, 0.8, 1], [1.003, 0.055, 0.6],
    ], 104);
    m.paint(SILVER).lathe([
      [1.003, 0.055, 0.6], [1.003, 0.066, 1], [0.997, 0.071, 1, 1], [0.972, 0.071, 1], [0.966, 0.065, 1, 1],
      [0.966, 0.020, 0],
    ], 96);
    m.paint(BLACK);
    plateWithHoles(m, 12, 0.970, 0.560, 0.775, 0.112, 0.024, 0.05, Math.PI / 12);
    m.lathe([[0.560, 0.030, 0.2], [0.545, 0.060, 0.8, 1], [0.47, 0.060, 0.6]], 64);
    m.paint(GOLD);
    aroundCircle(12, 0.905, 0, (x, y) => m.bolt(x, y, 0.024, 0.0185, 0.016));
  });
}

// A stand on two feet, which leaves the way of the red light free
function stand(m) {
  m.part(PART.body);
  for (const side of BOTH) {
    m.group(() => {
      const height = 1.000;
      m.move(side * 0.235, -0.545, -0.300).rotateZ(side * 0.226);
      m.paint(BLACK).group(() => m.move(0, -height / 2, 0).move(0, 0, -0.045)
        .slab(plate(0.098, height, 0.012), 0, 0.09, 0.010, { grad: 0.02, bottom: true, crown: 1.2 }));
      m.paint(SILVER);
      for (const y of [-0.16, -0.30, height * -0.93]) m.socketScrew(0, y, 0.045, 0.019, 0.014, 12);
    });
    m.group(() => {
      m.move(side * 0.462, FLOOR + 0.004, -0.20).upright();
      m.paint(BLACK).slab(plate(0.150, 1.26, 0.03), 0, 0.058, 0.012, { grad: 0.03, crown: 0.5 });
      m.paint(SILVER);
      for (const y of [-0.55, 0.55, -0.18]) m.socketScrew(0, y, 0.058, 0.021, 0.015, 12);
    });
  }
  m.paint(BLACK).group(() => m.move(0, FLOOR + 0.004, -0.74).upright()
    .slab(plate(0.80, 0.085, 0.01), 0, 0.050, 0.010, { grad: 0.02 }));
}

function middle(m) {
  m.part(PART.body);
  crankcase(m);
  covers(m);
  outlet(m);
  seat(m);
  for (let k = 0; k < 8; k++) petal(m, k);
  rotor(m);
  flywheel(m);
  stand(m);
}

/** The triangles of everything but the cylinders, and of one cylinder */
export function buildEngine() {
  const body = new Mesh(), bank = new Mesh();
  middle(body);
  cylinder(bank);
  return { body: body.data(), bank: bank.data() };
}

// The engine can come apart along its axes, like in an exploded drawing:
// heads, gaskets and barrels go outwards, the petals and the copper gear
// towards the reader, and the wheel away from them. The ruby and its gold
// ring stay. These are the longest ways; petals also go outwards.
const APART = {
  barrel: 0.145, head: 0.275, gasket: 0.212, rod: 0.165, trumpet: 0.090,
  petal: { out: 0.050, up: 0.150 }, rotor: 0.050, wheel: -0.32,
};
// The pieces start one after the other. In the order of the cylinders, then
// the time that the last piece needs
const DELAYS = [0, 0.13, 0.19, 0.06], LAST = 0.36;
/** How far a piece that starts after `delay` has come, 0 to 1 */
const gone = (apart, delay) => smooth(0, 1, clamp(apart * (1 + LAST) - delay));
/** The ways of the pieces of each cylinder, as the shader needs them: barrel, head, gasket */
export const piecesApart = (apart) => new Float32Array(DELAYS.flatMap((delay) => [
  APART.barrel * gone(apart, delay + 0.11), APART.head * gone(apart, delay),
  APART.gasket * gone(apart, delay + 0.05), 0,
]));

/**
 * The matrices of all parts, one after the other.
 *   run        how fast the engine runs, 0 to 1: it shakes, and the rods move
 *   crank      how far the shaft has turned (radians)
 *   throttle   how far the throttles are open, 0 to 1 (as run if missing)
 *   open       how far the petals are open, 0 to 1
 *   apart      how far the engine has come apart, 0 to 1
 */
export function partMatrices({ run = 0, crank = 0, throttle = run, open = 0, apart = 0 }) {
  const out = new Float32Array(PART.count * 16);
  const put = (part, matrix) => out.set(matrix, part * 16);
  put(PART.body, M4.identity());
  // The wheels rest with a hole behind the red light, and not with a bolt.
  put(PART.wheel, M4.multiply(M4.move(0, 0, APART.wheel * gone(apart, 0)), M4.rotateZ(Math.PI / 24 - crank)));
  put(PART.rotor, M4.multiply(
    M4.move(0, 0, APART.rotor * gone(apart, 0.2) * (1 - open)), M4.rotateZ(crank * 0.5)));
  for (let k = 0; k < 8; k++) {
    // Every second petal starts later and opens higher, so that none runs
    // into its neighbor.
    const isSecond = k % 2, turned = smooth(0, 1, clamp(open * 1.28 - (isSecond ? 0.28 : 0)));
    const away = gone(apart, 0.10 + isSecond * 0.10 + k * 0.012) * (1 - turned), { out: outwards, up } = APART.petal;
    put(PART.petal + k, M4.chain(
      M4.rotateZ(-k * TAU / 8),
      M4.move(0, PETAL.hinge + outwards * away, 0.318 + up * away + (isSecond ? 0.052 : 0.012) * turned),
      M4.rotateX(-PETAL.tilt - turned * 2.02),
    ));
  }
  const strength = Math.min(1, run * 1.4);
  for (let k = 0; k < 4; k++) {
    const phase = [0, 1, 3, 2][k] * Math.PI / 2, first = PART.bank + k * PART.stride; // the order of ignition
    // A head shakes by one or two pixels.
    const place = M4.chain(
      cylinderMatrix(k),
      M4.move(
        0.0022 * strength * Math.sin(crank * 12 + phase * 1.7), 0.0050 * strength * Math.sin(crank * 16 + phase), 0),
      M4.rotateZ(0.0018 * strength * Math.sin(crank * 12 + phase)),
    );
    const lift = (offset) => 0.042 * strength * (0.5 - 0.5 * Math.cos(crank * 8 + offset + phase));
    const rod = APART.rod * gone(apart, DELAYS[k] + 0.08);
    const intakePlace = M4.chain(
      place, M4.move(0, APART.head * gone(apart, DELAYS[k]), 0), intakeMatrix,
      M4.move(0, 0, APART.trumpet * gone(apart, DELAYS[k] + 0.17)),
    );
    put(first, place);
    put(first + ROD, M4.multiply(place, M4.move(0, lift(0) + rod, 0)));
    put(first + ROD + 1, M4.multiply(place, M4.move(0, lift(Math.PI) + rod, 0)));
    put(first + TRUMPET, M4.multiply(intakePlace, M4.move(0, 0, 0.022 * throttle)));
    put(first + THROTTLE, M4.chain(intakePlace, M4.move(0, 0, 0.115), M4.rotateX(0.16 + 1.25 * throttle)));
    put(first + 5, place); // no part has this number
  }
  return out;
}

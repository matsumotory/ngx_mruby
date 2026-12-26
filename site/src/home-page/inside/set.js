// The solid shape of the inside of the engine, one set for the wide and one
// for the tall picture (places.js). It is made of the parts of the engine and
// of more of the same kind, in four layers from the back to the front:
//
//   behind   the cylinders, the flywheel and six wheels, out of focus
//   frame    girders and pipes, with the ring around the ruby in the middle
//   panels   painted plates with gold bolts
//   glass    the tubes of the requests, over everything
//
// In front of them hang the flaps with a status, and the gauge, the list of
// tools and the red cover have their places between the panels.
import { RING } from '../engine/decals.js';
import { PART as ENGINE, TRUMPET, buildEngine } from '../engine/engine.js';
import { M4, Mesh, TAU, bezier, clamp, plate, roundPlate } from '../engine/mesh.js';
import { ENAMEL, MATERIAL } from '../engine/paint.js';
import { RUBY } from './camera.js';
import {
  HINGE_Z, LIST_ROWS, PART, PLACES, STUDIO, SURFACE, TEETH, TO_SIGN, TUBE, directionOf, flapHeight, inTube, polar, signOf,
} from './places.js';
import { NAMES, cornersOf } from './sheet.js';
import {
  AT, BOTH, eachVertex, fitting, girder, panel, refine, strap, takeOver, turnedGear, wheel, withSurface,
} from './solids.js';

const {
  armor: ARMOR, gold: GOLD, frame: FRAME, copper: COPPER, silver: SILVER, black: BLACK, red: RED, rubber: RUBBER,
  pipe: PIPE,
} = MATERIAL;

/** The place of the engine in this set, `away` behind the one where its ruby is this one */
const placeOfEngine = (away) => M4.chain(M4.move(0, 0, -away), M4.scale(1 / STUDIO.scale), M4.move(0, 0, -STUDIO.z));

// ---- Behind ----

function engineBehind(m, { body, bank }) {
  // Of the cylinders the fins, the rods and the leads, but no plate and no bolt of one, and no intake
  const isPart = (material, part, [x, y]) => part < ENGINE.bank + TRUMPET && y < 1.58 && material !== ARMOR
    && !(material === GOLD && Math.abs(x) > 0.33);
  for (const angle of [135, 45, 225, 315]) {
    const place = M4.multiply(placeOfEngine(0.26), M4.rotateZ(angle * Math.PI / 180 - Math.PI / 2));
    takeOver(m, bank, place, isPart, { shade: 0.95 });
  }
  takeOver(m, body, placeOfEngine(0.10), (_, part) => part === ENGINE.wheel);
  // A shallow bowl with sixteen ribs closes the back.
  m.paint(FRAME).lathe([
    [4.6, -0.62, -1.2], [2.10, -0.62, 0], [1.52, -0.62, 0.7], [1.50, -0.58, 1, 1], [1.44, -0.58, 1],
    [1.42, -0.62, 0.7, 1], [0.60, -0.62, 0.6], [0, -0.62, 0.2],
  ], 96);
  for (let i = 0; i < 16; i++) {
    m.group(() => m.rotateZ((i + 0.5) * TAU / 16).move(1.15, 0, -0.62)
      .slab(plate(0.62, 0.035, 0.01), -0.02, 0.05, 0.008, { grad: 0.01 }));
  }
}

// ---- The middle ----

// The front of the crankcase, its dial and its copper gear. The gauge takes the place of what would be under it.
function hub(m, { body }, { gauge }) {
  const isHub = (material, part, [x, y, z]) => {
    const radius = Math.hypot(x, y), toGauge = Math.hypot(x / STUDIO.scale - gauge.x, y / STUDIO.scale - gauge.y);
    return part === ENGINE.body && z > 0.10 && radius > 0.336 && radius < 0.70 && toGauge > gauge.radius + 0.030
      && [FRAME, SILVER, COPPER, ARMOR].includes(material);
  };
  takeOver(m, body, placeOfEngine(0), isHub, { spread: 0.16 });
  m.group(() => takeOver(m.part(PART.rotor), body, placeOfEngine(0), (_, part) => part === ENGINE.rotor));
}

// The gold ring, the seat of the ruby and its eight claws. The profile and
// the words are those of the ring on the engine (engine/decals.js).
function ringOfRuby(m) {
  const segments = 120, [u0, v0, u1, v1] = cornersOf('band'), inner = (RING.words.radius - 0.153) * RUBY.scale;
  const profile = (steps) => steps.map(([radius, height, ...rest]) =>
    [radius * RUBY.scale, RUBY.z + height * RUBY.scale, ...rest]);
  const unrolled = (x, y, isEnd) => {
    let around = Math.atan2(-y, -x) / TAU;
    if (around < -1e-6) around += 1;
    if (isEnd) around = 1;
    const across = clamp((Math.hypot(x, y) - inner) / (0.306 * RUBY.scale));
    return [u0 + (u1 - u0) * (1 - around), v0 + (v1 - v0) * across];
  };
  m.paint(GOLD).lathe(profile(RING.rim), segments);
  m.lathe(profile(RING.lip), segments);
  m.lathe(profile(RING.band), segments, { start: Math.PI, seam: true, uv: unrolled });
  m.paint(BLACK).lathe([[0.2862, -0.03, 0], [0.2862, 0.105, 0.5]], 72);
  m.lathe([[0.2036, 0.1070, 0.2], [0.1965, 0.0530, 0.05], [0.1965, -0.03, 0]], 64);
  m.paint(GOLD);
  for (let i = 0; i < 8; i++) {
    m.group(() => m.rotateZ((i + 0.5) * TAU / 8).move(0.1908, 0, 0.102).rotateY(-0.35).lathe([
      [0.0110, -0.026, 0.4], [0.0110, 0.0035, 1], [0.0092, 0.0088, 1, 1], [0.0053, 0.0118, 1, 1], [0, 0.0127, 1, 1],
    ], 14));
  }
}

// ---- The tubes ----

// What holds a tube: a girder, the fittings of its two ends, straps with
// their feet, and at its end a block with the sign
function tubeMounts(m, tube, signEm) {
  const { length, sign, straps } = tube, angle = directionOf(tube);
  girder(m, angle, 0.60, length + tube.beyond);
  m.group(() => {
    m.rotateZ(angle).move(0, 0, TUBE.z).rotateY(Math.PI / 2);
    fitting(m, 1, 0.284);
    fitting(m, -1, length);
    for (const at of straps) m.group(() => strap(m.move(0, 0, at)));
  });
  for (const at of straps) {
    m.group(() => {
      m.rotateZ(angle).move(at, 0, 0);
      for (const side of BOTH) {
        m.paint(SILVER).group(() =>
          m.move(0, side * 0.092, 0).slab(plate(0.048, 0.056, 0.010), -0.03, 0.030, 0.006, { grad: 0.01 }));
        m.paint(GOLD).bolt(0, side * 0.092, 0.030, 0.0125, 0.012, { turn: side });
      }
    });
  }
  m.group(() => {
    m.rotateZ(angle).move(length + TO_SIGN, 0, 0);
    m.paint(FRAME).slab(plate(0.190, 0.236, 0.026), -0.05, 0.176, 0.010, {
      slope: [0.020, 0.016], grad: 0.03, crown: 0.5,
    });
    m.paint(GOLD);
    for (const y of [0.084, -0.084]) m.bolt(0.058, y, 0.176, 0.0135, 0.013, { turn: y * 9 });
  });
  const width = signEm * NAMES[sign] + 0.058, height = signEm * 1.46;
  m.group(() => {
    m.move(...signOf(tube), 0.170);
    m.paint(SILVER).slab(plate(width + 0.016, height + 0.016, 0.018), 0, 0.018, 0.004, { grad: 0.004 });
    m.paint(BLACK).slab(plate(width, height, 0.013), 0.010, 0.024, 0.003, { grad: 0.01, crown: 0.6 });
  });
}

function tubeGlass(m, tube) {
  const [from, to] = [0.36, tube.length - 0.08].map((distance) => inTube(tube, distance)), pieces = 14;
  const points = Array.from({ length: pieces + 1 }, (_, i) => from.map((x, k) => x + (to[k] - x) * i / pieces));
  m.tube(points, TUBE.radius, 40);
}

// ---- Pipes ----

function pipes(m, { pipes: all, latePipe }) {
  if (latePipe) {
    withSurface(m, SURFACE.late, () => {
      const [radius, ...points] = latePipe, middles = bezier(...points, 100);
      m.paint(PIPE).tube(bezier(...points, 30), radius, 14);
      for (const at of [30, 52, 74]) {
        m.group(() => m.move(...middles[at]).rotateY(Math.PI / 2).paint(SILVER).lathe([
          [radius + 0.001, -0.020, 0.5], [radius + 0.009, -0.018, 1, 1], [radius + 0.009, 0.018, 1],
          [radius + 0.001, 0.020, 0.5, 1],
        ], 26));
      }
    });
  }
  for (const [material, radius, ...points] of all) {
    m.paint(material).tube(bezier(...points, 30), radius, 14);
    if (material !== RUBBER) continue;
    for (const [x, y, z] of [points[0], points[3]]) { // the gold ends of a hose
      m.group(() => m.move(x, y, z - 0.02).paint(GOLD).lathe([
        [0.028, -0.02, 0.4], [0.028, 0.012, 1], [0.023, 0.018, 1, 1], [0.021, 0.034, 1], [0.017, 0.038, 1, 1],
      ], 16));
    }
  }
}

// ---- The gauge: a gold gear that turns with the ring around the ruby, and in it the dial and its hand ----

function gauge(m, glass, { x, y, radius }, dial) {
  m.group(() => {
    m.move(x, y, 0).paint(GOLD);
    // On the line between the two axes, a tooth of one gear meets a gap of
    // the other. The gear of the ruby has a tooth at the angle 0.
    const toGauge = Math.atan2(y, x), toRuby = Math.atan2(-y, -x);
    const teeth = (toGauge * TEETH.ruby + toRuby * TEETH.gauge) / TAU - 0.5;
    m.group(() => turnedGear(m.rotateZ((teeth - Math.round(teeth)) * TAU / TEETH.gauge).part(PART.gauge),
      TEETH.gauge, radius + 0.0045, radius - 0.0075, radius - 0.040, -0.026, 0.004, 0.003, { spread: 0.35 }));
    m.paint(BLACK).lathe([[radius + 0.012, -0.034, 0.2], [radius - 0.05, -0.034, 0.2]], 72);
    // Its bed is open towards the ruby, where the two gears meet.
    const half = 2.18, steps = 44;
    const arc = (r, sign) => Array.from({ length: steps + 1 }, (_, i) =>
      polar(r, toRuby + Math.PI - sign * half + sign * 2 * half * i / steps));
    m.paint(FRAME).slab([...arc(radius + 0.062, 1), ...arc(radius + 0.012, -1)], -0.14, 0.036, 0.006, { grad: 0.012 });
    m.paint(GOLD);
    for (let i = -3; i <= 3; i++) {
      m.bolt(...polar(radius + 0.037, toRuby + Math.PI + i * 0.62), 0.036, 0.0105, 0.010, { turn: i });
    }
    m.lathe([
      [radius - 0.042, -0.02, 0.4], [radius - 0.040, 0.030, 1, 1], [radius - 0.046, 0.042, 1, 1],
      [radius - 0.060, 0.042, 1], [radius - 0.066, 0.030, 0.6, 1], [radius - 0.068, 0.002, 0.2],
    ], 80);
    const [u0, v0, u1, v1] = cornersOf(dial), size = (radius - 0.066) * 2;
    const uv = (px, py) => [(u0 + u1) / 2 + (u1 - u0) * px / size, (v0 + v1) / 2 + (v1 - v0) * py / size];
    withSurface(m, SURFACE.dial, () =>
      m.paint(RUBBER).lathe([[radius - 0.066, 0.004, 0.6], [0, 0.004, 1]], 64, { uv }));
    m.part(PART.hand);
    withSurface(m, SURFACE.dial, () => m.paint(SILVER).slab([
      [-0.050, -0.0085], [radius - 0.120, -0.0040], [radius - 0.098, 0], [radius - 0.120, 0.0040], [-0.050, 0.0085],
    ], 0.016, 0.022, 0.002, { grad: 0.002 }));
    m.paint(GOLD).lathe([[0.022, 0.010, 0.5], [0.022, 0.027, 1], [0.017, 0.033, 1, 1], [0, 0.034, 1]], 24);
  });
  // The glass dome over the dial. The brightness 0 tells it from the tubes.
  const dome = radius - 0.062;
  glass.group(() => glass.move(x, y, 0).lathe(Array.from({ length: 13 }, (_, i) => {
    const a = i / 12 * Math.PI / 2;
    return [dome * Math.cos(a), 0.026 + 0.062 * Math.sin(a), 0, i > 0];
  }), 64));
}

// ---- The flaps: an enamel plate with a status that hangs on a hinge above the panels ----

function hinge(m, width) {
  const end = width / 2 + 0.045;
  m.paint(FRAME).group(() => m.rotateY(Math.PI / 2)
    .lathe([[0, -end, 0.6], [0.0095, -end, 0.8], [0.0095, end, 0.8], [0, end, 0.6]], 14));
  for (const side of BOTH) {
    m.group(() => {
      m.move(side * (width / 2 + 0.028), 0, 0).paint(GOLD).group(() => m.rotateY(Math.PI / 2).lathe([
        [0.010, -0.012, 0.5], [0.021, -0.011, 1, 1], [0.021, 0.011, 1], [0.010, 0.012, 0.5, 1],
      ], 18));
      m.paint(FRAME).slab(plate(0.030, 0.052, 0.008), -0.17, 0.006, 0.004, { grad: 0.01 });
    });
  }
}

function flap(m, { status, width }) {
  const height = flapHeight({ width }), [u0, v0, u1, v1] = cornersOf(status);
  const uv = (x, y) => [u0 + (u1 - u0) * (x / width + 0.5), v0 + (v1 - v0) * (y / height + 0.5)];
  m.group(() => {
    m.move(0, -height / 2 - 0.004, 0);
    m.paint(FRAME).slab(roundPlate(width, height, 0.032), -0.013, -0.002, 0.004, { grad: 0.02, bottom: true });
    m.paint(ENAMEL).slab(roundPlate(width - 0.010, height - 0.010, 0.028), -0.004, 0.009, 0.006, {
      grad: 0.012, crown: 0.42, uv,
    });
    for (const x of BOTH) {
      for (const y of BOTH) { // a gold eyelet in each corner
        m.group(() => {
          m.move(x * (width / 2 - 0.034), y * (height / 2 - 0.034), 0.0085);
          m.paint(GOLD).lathe([
            [0.0135, 0, 0.5], [0.0125, 0.0035, 1, 1], [0.0080, 0.0040, 1, 1], [0.0065, 0.0005, 0.3, 1],
          ], 18);
          m.paint(BLACK).lathe([[0.0068, 0.0006, 0], [0, 0.0006, 0]], 14);
        });
      }
    }
  });
  for (const side of [-1, 0, 1]) { // what holds it on the hinge
    m.group(() => m.paint(GOLD).move(side * width * 0.34, 0, 0).rotateY(Math.PI / 2).lathe([
      [0.011, -0.034, 0.5], [0.0155, -0.032, 1, 1], [0.0155, 0.032, 1], [0.011, 0.034, 0.5, 1],
    ], 16));
  }
}

function flaps(m, all) {
  all.forEach((own, i) => m.group(() => {
    m.move(own.x, own.y, HINGE_Z);
    if (all.findIndex(({ x }) => x === own.x) === i) hinge(m, own.width);
    flap(m.part(PART.flap + i), own);
  }));
}

// ---- The list of tools: a black glass until its words light up in the third scene ----

function list(m, { x, y, width, height }) {
  m.group(() => {
    m.move(x, y, 0);
    m.paint(FRAME).slab(plate(width + 0.040, height + 0.040, 0.034), -0.12, 0.046, 0.007, {
      slope: [0.008, 0.006], grad: 0.010,
    });
    m.paint(GOLD).loft(plate(width + 0.006, height + 0.006, 0.022), [
      [0, 0.040, 0.4], [0, 0.052, 0.9], [0.0018, 0.0540, 1, 1], [0.0060, 0.0540, 1, 1], [0.0078, 0.049, 0.6, 1],
    ], { top: false });
    m.paint(BLACK).slab(plate(width - 0.004, height - 0.004, 0.018), 0.030, 0.0495, 0.003, {
      grad: 0.012, crown: 0.30,
    });
    m.paint(FRAME);
    LIST_ROWS.slice(1).forEach((row, i) => { // a thin line between two rows
      const between = (row + LIST_ROWS[i]) / 2;
      m.group(() => m.move(0, height * (0.5 - between), 0.0485)
        .slab(plate(width - 0.050, 0.0045, 0.001), 0, 0.0035, 0.001, { grad: 0.001 }));
    });
  });
}

// ---- The upper edge of the red cover of the third act, into which the last red line goes ----

function redCover(m, outline, fade) {
  const first = m.count, top = outline[2][1];
  panel(m, { outline, material: RED, z: 0.030, isTrimmed: true, tilt: [7, 0], crown: 0.30, bolts: [1, 4] });
  m.paint(RED);
  for (const side of BOTH) {
    for (let i = 0; i < 4; i++) { // ribs
      m.group(() => m.move(side * 0.40, top - 0.30 - i * 0.13, 0.060)
        .slab(roundPlate(0.30, 0.044, 0.021, 4), 0, 0.026, 0.012, { grad: 0.01 }));
    }
  }
  m.group(() => { // where the tube of the MCP server ends
    m.move(0, top + 0.02, 0.075).rotateX(Math.PI / 2);
    fitting(m, 1, -0.115);
    m.paint(SILVER).lathe([[0.058, -0.24, 0.6], [0.058, 0.10, 0.9]], 32);
  });
  // It gets darker downwards.
  eachVertex(m, first, (numbers, at) => {
    const below = (top - 0.10 - numbers[at + AT.y]) * fade;
    if (below > 0) numbers[at + AT.brightness] = Math.max(-2, numbers[at + AT.brightness] - below);
  });
}

/** The triangles of the set, of its glass, and of what is behind */
export function buildSet(layout) {
  const places = PLACES[layout], isWide = layout === 'wide', engine = buildEngine();
  const behind = new Mesh(), set = new Mesh(), glass = new Mesh();
  engineBehind(behind, engine);
  places.wheels.forEach((own, i) => wheel(behind.part(PART.wheel + i), own));

  hub(set, engine, places);
  for (const tube of Object.values(places.tubes)) {
    tubeMounts(set, tube, places.signEm);
    tubeGlass(glass, tube);
  }
  for (const own of places.panels) panel(set, own);
  pipes(set, places);
  ringOfRuby(set);
  gauge(set, glass, places.gauge, isWide ? 'dialWide' : 'dialTall');
  refine(set, 0.13);
  // What follows is small, or no shade falls on it, and stays as it is.
  flaps(set, places.flaps);
  withSurface(set, SURFACE.late, () => list(set, places.list));
  withSurface(set, SURFACE.late, () => redCover(set, places.redCover, isWide ? 1.6 : 10));
  return { set: set.data(), glass: glass.data(), behind: behind.data() };
}

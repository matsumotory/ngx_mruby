// What shines inside the engine at one moment (scenes.js): the balls of light
// that the requests are, the tails and the haze around them, and the lights
// that they and the signs throw on what is near.
//
// A quad is a flat picture in space: its middle `at`, its `width` and
// `height`, `color` and `opacity`, what it shows, `kind` (shaders.js, QUAD),
// and `more`, four numbers for the shader. It faces the reader, unless it has
// an `along`, the direction of its width, or `isFlat` on the board.
//
// A light is a line `from` one point `to` another, with a `color`, a
// `strength`, and an `end`, the strength at its other end if it is another one.
import { clamp, mix, smooth } from '../engine/mesh.js';
import { INSIDE_LIGHT as COLOR } from '../engine/paint.js';
import { RUBY } from './camera.js';
import { LIST_ROWS, PLACES, TUBE, inTube, signOf } from './places.js';
import { handAngle } from './scenes.js';
import { QUAD } from './shaders.js';

// How large a request is, how long its tail (pixels), and the pixels of a unit
// up to which the light around it grows with the picture
const OWN = { wide: { radius: 0.030, tail: 98, unit: 470 }, tall: { radius: 0.038, tail: 64, unit: 262 } };

const haze = (at, radius, opacity, color = COLOR.request) =>
  ({ at, width: radius * 2, height: radius * 2, color, opacity, kind: QUAD.haze });
/** A quad from one point to another, `height` across */
const streak = (from, to, height, color, opacity, kind = QUAD.tail) => {
  const way = to.map((x, i) => x - from[i]), width = Math.hypot(...way);
  return {
    at: from.map((x, i) => (x + to[i]) / 2), width, height, along: way.map((x) => x / width), color, opacity, kind,
  };
};

/** `unit` is that of the camera (camera.js). */
export function lightsAt(moment, unit) {
  const { layout, others, tokens, signs, offered, reading, redLine, fire } = moment;
  const { tubes, gauge, list } = PLACES[layout], own = OWN[layout], balls = [], glows = [], lights = [];
  // In a closer view, the light around a request stays as large and as strong on the screen.
  const closer = Math.min(1, own.unit / unit);
  /** Where a tail of this length ends: it does not leave the tube */
  const tailOf = ({ tube, at, way }, length) => clamp(at - way * length, 0.36, tubes[tube].length);

  for (const request of moment.requests) {
    const { tube, at, way, isLit, opacity } = request, point = inTube(tubes[tube], at);
    const ball = { at: point, width: own.radius * 2, height: own.radius * 2, kind: QUAD.request };
    if (!isLit) {
      balls.push({ ...ball, color: COLOR.refused, opacity });
      continue;
    }
    // Some of the red of the ruby stays on it until it is out of the ring.
    const red = way > 0 ? 1 - smooth(0.40, 0.56, at) : 0;
    const color = COLOR.request.map((x, i) => mix(x, COLOR.fromRuby[i], red)), tail = tailOf(request, own.tail / unit);
    balls.push({ ...ball, color: color.map((x) => x * 0.95), opacity: 1, more: [1, 0, 0, 0] });
    if (Math.abs(at - tail) > 0.01) {
      glows.push(streak(inTube(tubes[tube], tail), point, own.radius * 2.5, color, 0.95 * others));
    }
    glows.push(haze(point, 0.088 * Math.max(0.75, closer), 0.44 * others, color));
    const [x, y] = inTube(tubes[tube], 1);
    lights.push({
      from: point, to: [point[0] - x * way * 0.10, point[1] - y * way * 0.10, TUBE.z], color,
      strength: 1.5 * others * closer, end: 0.4 * others * closer,
    });
  }

  for (const token of tokens) {
    const tube = tubes[token.tube], point = inTube(tube, token.at), tail = inTube(tube, tailOf(token, 0.055));
    balls.push({
      at: point, width: 0.030, height: 0.030, color: COLOR.token, opacity: 1, kind: QUAD.request, more: [1, 0, 0, 0],
    });
    glows.push(streak(tail, point, 0.030, COLOR.answer, 0.8), haze(point, 0.040, 0.36, COLOR.answer));
  }
  if (tokens.length) {
    // One light for all: from the first to the last one, or to the middle one if they are in two tubes
    const first = tokens[0], middle = tokens[tokens.length >> 1], last = tokens.at(-1), tube = tubes[first.tube];
    const end = [last, middle, first].find((token) => token.tube === first.tube);
    lights.push({ from: inTube(tube, first.at), to: inTube(tube, end.at), color: COLOR.answer, strength: 0.42 });
  }

  for (const [name, tube] of Object.entries(tubes)) {
    const [x, y] = signOf(tube), lit = signs[name] || 0;
    if (lit > 0.02) { // two small lamps in front of a sign that is reached
      for (const side of [-1, 1]) {
        lights.push({
          from: [x + side * 0.11, y - 0.02, 0.235], to: [x + side * 0.11, y + 0.02, 0.235], color: COLOR.sign,
          strength: 0.40 * lit * others,
        });
      }
      glows.push(haze([x, y, 0.20], 0.17, 0.16 * lit * others, COLOR.signHaze));
    }
    if (offered > 0.02 && name.startsWith('model')) {
      const from = [x - 0.05, y, 0.26], to = [x + 0.05, y, 0.26];
      glows.push(haze([x, y, 0.20], 0.15, 0.20 * offered));
      lights.push({ from, to, color: COLOR.request, strength: 0.5 * offered });
    }
  }

  if (reading > 0.01) { // from the ring to the foot of the hand, and along the hand
    const away = Math.hypot(gauge.x, gauge.y), angle = handAngle(moment), reach = gauge.radius - 0.11;
    const start = [gauge.x / away * 0.20, gauge.y / away * 0.20, 0.120], foot = [gauge.x, gauge.y, 0.050];
    const tip = [gauge.x + reach * Math.cos(angle), gauge.y + reach * Math.sin(angle), 0.045];
    glows.push(
      streak(start, foot, 0.024, COLOR.request, 0.9 * reading, QUAD.look),
      streak(foot, tip, 0.026, COLOR.request, 0.9 * reading, QUAD.look),
      haze(tip, 0.050, 0.45 * reading),
    );
    lights.push({ from: foot, to: tip, color: COLOR.request, strength: 0.26 * reading });
  }

  moment.rows.forEach((read, i) => { // behind the rows of the list
    const allowed = i ? 0 : moment.allowed, lit = Math.max(read, allowed);
    if (lit <= 0.02) return;
    glows.push({
      at: [list.x, list.y + list.height * (0.5 - LIST_ROWS[i + 1]), 0.062], width: list.width * 0.98,
      height: list.height * 0.235, isFlat: true, color: read > allowed ? COLOR.request : COLOR.sign,
      opacity: 0.20 * lit, kind: QUAD.row,
    });
  });

  if (redLine > 0) { // straight down, over the edge of the red cover and out of the picture
    const end = mix(0.30, 3.4, smooth(0, 1, redLine));
    glows.push(streak([0, -0.30, 0.215], [0, -end, 0.215], 0.050, COLOR.ruby, 1, QUAD.line));
    lights.push({
      from: [0, -0.34, 0.17], to: [0, -Math.min(end, 1.05), 0.17], color: COLOR.ruby,
      strength: 0.42 * redLine, end: 0.30 * redLine,
    });
  }
  if (fire > 0.5) glows.push(haze([0, 0, RUBY.z + 0.07], 0.42, 0.16 * (fire - 0.5), COLOR.ruby)); // around the ruby
  return { balls, glows, lights };
}

// What happens inside the engine at one place of the scroll. The same place
// always gives the same moment: nothing here remembers the one before.
//
// Every request goes into the ruby, and the ruby decides. One that passes
// stays white and runs on to its destination, whose sign lights up. The light
// of one that is refused goes out: it comes back as a ball of gray glass and
// stays below the flap with the status, which falls down at the entry.
//
//   1  model-a and model-b pass. The key may not use model-c: 403.
//   2  A request of the key `trial` passes, and the tokens of its answer come
//      back. When all are through, the gauge goes to the limit, and the next
//      request of the key is refused: 429.
//   3  search_documents is on the list of the profile `documents` and goes to
//      the MCP server. write_note is not: 403. Then the red line leaves the
//      ruby for the third act.
import { M4, clamp, mix, smooth } from '../engine/mesh.js';
import { viewAt } from './camera.js';
import { BUDGET, FALLS, FOLDS, LENGTH, MODELS, PANS, REFUSALS, TOOLS } from './cues.js';
import { HINGE_Z, PART, PLACES, SCALE, flapHeight } from './places.js';

const DEGREES = Math.PI / 180;

// Distances from the axis. A request has reached the ruby at AT_RUBY, where
// the ring hides it; its name stays outside, at NAME_FROM or more.
const AT_RUBY = 0.30, NAME_FROM = 0.46;
const LEAVES = 0.060;              // how long a request needs from the ruby to its destination
const BEHIND_RUBY = 0.16;          // the way of a token from one tube to the next, which nobody sees
const HAND_AT = 0.36;              // where the hand of the gauge is before the answer, as SCALE.limit

// What the two pictures do in another way: where a refused request comes to
// rest, and how far it goes on towards the entry while its flap is down; how
// bright the ruby is after the first request of a scene; and how much one sees
// of the things that belong to the third scene before it.
const OWN = {
  wide: { rest: 0.560, retreat: 0.24, awake: 0.52, dark: 0.055 },
  tall: { rest: 0.480, retreat: 0.11, awake: 0.58, dark: 0.040 },
};

// ---- Ways to move, from 0 to 1 while t goes from 0 to 1 ----

/** A flap falls, swings past its place and back. */
function falling(t) {
  if (t < 0.44) return Math.pow(t / 0.44, 2.3);
  const u = (t - 0.44) / 0.56;
  return 1 + 0.21 * Math.sin(u * 2 * Math.PI) * (1 - u) * (1 - u);
}
/** The ring draws back a little, turns, and stops with a jolt. */
function jolting(t) {
  if (t < 0.24) return -0.05 * Math.sin(Math.PI * t / 0.24);
  const u = (t - 0.24) / 0.76;
  if (u < 0.55) return Math.pow(u / 0.55, 2.3);
  const w = (u - 0.55) / 0.45;
  return 1 + 0.07 * Math.sin(w * 2 * Math.PI) * (1 - w);
}

/**
 * The moment at `p`. `layout` is 'wide' or 'tall'. In what it gives, a place
 * in a tube is the name of the tube and the distance from the axis of the
 * ruby, `way` is 1 outwards and -1 inwards, and most numbers go from 0 to 1.
 */
export function momentAt({ p = 0, layout = 'wide' }) {
  const time = clamp(p) * LENGTH, { tubes } = PLACES[layout], own = OWN[layout];
  const after = (from, duration) => smooth(from, from + duration, time);
  const until = (from, duration) => 1 - smooth(from, from + duration, time);
  const progress = ([from, to]) => (time - from) / (to - from);
  const endOf = (tube) => tubes[tube].length - 0.085;
  const toSecond = smooth(...PANS[0], time), toThird = smooth(...PANS[1], time);

  // ---- The requests, and their names ----
  const requests = [], names = [];
  /** From the entry into the ruby and, if it passes, on to the tube `to` */
  const pass = ([starts, arrives, decided], name, to) => {
    const t = progress([starts, arrives]), at = mix(endOf('entry'), AT_RUBY, Math.pow(clamp(t), 1.2));
    if (t > 0 && t < 1) requests.push({ tube: 'entry', at, way: -1, isLit: true, opacity: 1 });
    // The name stays at the entry while the ruby decides.
    const shown = after(starts, 0.010) * (to ? until(decided, 0.012) : 1);
    if (t > 0 && shown > 0 && (to || time < decided)) {
      names.push({ tube: 'entry', at: Math.max(at, NAME_FROM), name, isLit: true, opacity: shown });
    }
    const t2 = (time - decided) / LEAVES;
    if (!to || t2 <= 0 || t2 >= 1) return;
    const out = mix(AT_RUBY, endOf(to), 1 - Math.pow(1 - t2, 1.4));
    requests.push({ tube: to, at: out, way: 1, isLit: true, opacity: 1 });
    names.push({
      tube: to, at: Math.max(out, NAME_FROM), name, isLit: true,
      opacity: after(decided + 0.006, 0.012) * until(decided + LEAVES - 0.014, 0.012),
    });
  };
  /** Out of the ruby again after the refusal of scene i: a quick push, then slowly on towards the entry */
  const comeBack = (i, name) => {
    const since = time - REFUSALS[i], opacity = until(FOLDS[i][0], 0.030);
    if (since <= 0 || opacity <= 0) return;
    const at = mix(AT_RUBY, own.rest, 1 - Math.exp(-since / 0.013)) + own.retreat * Math.max(0, since - 0.030) / 0.31;
    requests.push({ tube: 'entry', at, way: 1, isLit: false, opacity });
    // In a tall picture, the flap of the later scenes hangs beside the entry, and the name keeps its place below it.
    const nameAt = layout === 'tall' && i ? Math.min(at, own.rest) : at;
    names.push({
      tube: 'entry', at: Math.max(nameAt, NAME_FROM), name, isLit: false, opacity, below: smooth(0, 0.036, since),
    });
  };
  pass(MODELS.a, 'model-a', 'modelA');
  pass(MODELS.b, 'model-b', 'modelB');
  pass(MODELS.c, 'model-c');
  comeBack(0, 'model-c');
  pass(BUDGET.first, 'trial', 'modelA');
  pass(BUDGET.second, 'trial');
  comeBack(1, 'trial');
  pass(TOOLS.search, 'search_documents', 'mcp');
  pass(TOOLS.write, 'write_note');
  comeBack(2, 'write_note');

  // ---- The tokens of the answer: back through the tube of model-a, behind the ruby, and out at the entry ----
  const tokens = [], { answer } = BUDGET;
  const back = endOf('modelA') - AT_RUBY, home = endOf('entry') - AT_RUBY;
  for (let i = 0; i < answer.tokens; i++) {
    const gone = (time - answer.start - i * answer.gap) / answer.way * (back + home + BEHIND_RUBY);
    if (gone > 0 && gone < back) tokens.push({ tube: 'modelA', at: AT_RUBY + back - gone, way: -1 });
    else if (gone > back + BEHIND_RUBY && gone < back + home + BEHIND_RUBY) {
      tokens.push({ tube: 'entry', at: AT_RUBY + gone - back - BEHIND_RUBY, way: 1 });
    }
  }

  // ---- The flaps, the ring and the gauge ----
  const flaps = FALLS.map((fall, i) => falling(clamp(progress(fall))) * (1 - smooth(...FOLDS[i], time)));
  const fallen = clamp(Math.max(...flaps)), turned = jolting(clamp(progress(BUDGET.counted)));

  // ---- The light in the ruby ----
  //
  // It wakes with the first request of a scene and stays awake until the
  // refusal, so that it does not go dark between two requests. It gets
  // brighter while the ruby decides, and flashes with the decision.
  const during = ([, arrives], from, to = 0.030) => smooth(arrives - 0.004, arrives + 0.010, time) * until(from, to);
  const flash = (at, fades) => (time < at ? 0 : smooth(at, at + 0.005, time) * Math.exp(-(time - at) / fades));
  const passing = [MODELS.a, MODELS.b, BUDGET.first, TOOLS.search];
  const all = [MODELS.a, MODELS.b, MODELS.c, BUDGET.first, BUDGET.second, TOOLS.search, TOOLS.write];
  const redLine = smooth(...TOOLS.line, time);
  const fire = Math.max(
    0.28 * (1 - 0.75 * fallen),
    0.86 * until(0.02, 0.09), // as at the end of the first act
    own.awake * Math.max(...[MODELS.a, BUDGET.first, TOOLS.search].map((first, i) => during(first, REFUSALS[i]))),
    0.70 * Math.max(...all.map((request) => during(request, request[2]))),
    1.05 * Math.max(...passing.map((request) => flash(request[2], 0.050))),
    1.15 * Math.max(...REFUSALS.map((at) => flash(at, 0.024))),
    1.10 * redLine,
  );

  // ---- The signs, the list, and what else gets light ----
  const reached = ([, , decided]) => after(decided + LEAVES - 0.008, 0.016);
  const signs = {
    modelA: Math.max(reached(MODELS.a) * until(0.395, 0.025), reached(BUDGET.first) * until(1.49, 0.06)),
    modelB: reached(MODELS.b) * until(0.412, 0.014),
    // The MCP server gets dimmer, then dark: the call that is refused never comes to it.
    mcp: reached(TOOLS.search) * mix(0.20, 1, until(2.520, 0.022)) * until(2.560, 0.030),
  };
  // The light goes down the list, over its three rows 0 to 2.
  const row = progress(TOOLS.reads) * 3.4 - 0.7;
  const rows = [0, 1, 2].map((i) => (row > -0.7 && row < 2.7 ? Math.max(0, 1 - Math.abs(row - i) * 1.15) : 0));
  const lasting = ([from, to]) => after(from, 0.010) * until(to - 0.004, 0.012);

  return {
    time, layout, requests, names, tokens,
    flaps, fallen,                     // how far each flap is down (it swings a little over 1), and the one that is
    turned,                            // the ring, by one tooth
    // The gauge: where its hand is on the scale, and its light
    hand: HAND_AT + (SCALE.limit + 0.022 - HAND_AT) * turned,
    dial: mix(mix(0.50, 1.25, toSecond), 0.50, toThird) * mix(1, 0.72, fallen),
    fire, redLine,                     // the light in the ruby, and how far the red line has come
    others: 1 - 0.42 * fallen,         // while a flap is down, all other lights are dimmer
    signs,                             // how far the sign of each tube is on
    offered: after(MODELS.offered[0], 0.008) * until(MODELS.offered[1] - 0.008, 0.012), // light on both models
    reading: Math.max(...BUDGET.reads.map(lasting)), // the thin light from the ruby to the gauge
    allowed: after(TOOLS.search[1] + 0.002, 0.012) * until(TOOLS.search[2] + LEAVES, 0.024), // search_documents
    rows,                                                       // the rows of the list as the ruby reads them
    list: smooth(0.35, 0.85, toThird),                          // the words on the list
    late: mix(own.dark, 1, smooth(0.25, 0.85, toThird)),        // everything that waits for the third scene
    scenes: [1 - toSecond, toSecond * (1 - toThird), toThird],  // how far each scene is there
  };
}

/** The angle of the hand of the gauge, in radians */
export const handAngle = ({ hand }) => (SCALE.zero - SCALE.sweep * hand) * DEGREES;

// ---- Where the moving parts are ----

/**
 * The matrices of the parts in the order of PART, and the flap that is down:
 * `flap`, its hinge (x, y), half of its width and its height, and `flapTurn`,
 * the cosine and the sine of its angle. Without one, half of the width is 0.
 */
export function partsAt(state, { time, layout, flaps, turned, ...moment }) {
  const { gauge, wheels, flaps: places } = PLACES[layout], out = Array.from({ length: PART.count }, M4.identity);
  const around = (x, y, z, turn) => M4.chain(M4.move(x, y, z), turn, M4.move(-x, -y, -z));
  out[PART.rotor] = M4.rotateZ(-7.5 * DEGREES * turned);                      // 48 teeth
  out[PART.gauge] = around(gauge.x, gauge.y, 0, M4.rotateZ(360 / 42 * DEGREES * turned));
  out[PART.hand] = around(gauge.x, gauge.y, 0, M4.rotateZ(handAngle(moment)));
  wheels.forEach(([x, y, , radius], i) => {
    out[PART.wheel + i] = around(x, y, 0, M4.rotateZ((i % 2 ? -1 : 1) * 0.16 * time / radius));
  });

  // Of the flaps on one hinge, only one is there: the one that falls, or else the first one, folded up.
  const scene = flaps.findIndex((down) => down > 0.0005), { pitch } = viewAt(state);
  const falls = places.findIndex(({ scenes }) => scenes.includes(scene));
  let flap = [0, 0, 0, 0], flapTurn = [1, 0];
  places.forEach((own, i) => {
    const { x, y, width } = own, isSame = (other) => other.x === x, isFirst = places.findIndex(isSame) === i;
    const down = i === falls ? flaps[scene] : 0;
    // Folded up it leans back over its hinge, and down it faces the camera.
    const angle = mix(Math.PI * 0.52, -pitch * DEGREES, down);
    const isThere = i === falls || (isFirst && !(falls >= 0 && isSame(places[falls])));
    out[PART.flap + i] = isThere ? around(x, y, HINGE_Z, M4.rotateX(angle)) : M4.scale(0);
    if (down > 0.02) {
      flap = [x, y, width / 2, flapHeight(own)];
      flapTurn = [Math.cos(angle), Math.sin(angle)];
    }
  });
  return { matrices: new Float32Array(out.flat()), flap, flapTurn };
}

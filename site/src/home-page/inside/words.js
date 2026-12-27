// Which words the picture shows at one moment (scenes.js), and where: on the
// signs at the ends of the tubes, on the list of tools, and at the requests.
// They come from the sheet (sheet.js) as quads (lights.js).
import { clamp, mix } from '../engine/mesh.js';
import { INSIDE_WORDS as COLOR } from '../engine/paint.js';
import { phoneness } from './camera.js';
import { LIST_ROWS, PLACES, TUBE, inTube, signOf } from './places.js';
import { QUAD } from './shaders.js';
import { CELLS, EM, NAMES, SHEET } from './sheet.js';

/** `unit` is that of the camera (camera.js), and `aspect` the width of the picture divided by its height. */
export function wordsAt(moment, unit, aspect) {
  const { layout, signs, others, offered, rows, allowed, scenes } = moment, isWide = layout === 'wide';
  const { tubes, signEm, list } = PLACES[layout], words = [];
  /** A name with letters of the size `em`. `at` is its middle, or its start in a row; `haze` is the light around it. */
  const write = (name, at, em, color, opacity, { haze = [0, 0, 0], isFlat = false, isRow = false } = {}) => {
    if (opacity < 0.02) return;
    const [left, top, cellWidth, cellHeight] = CELLS[name], height = em * cellHeight / EM;
    const width = height * cellWidth / cellHeight, [x, y, z] = at;
    words.push({
      at: [isRow ? x + width / 2 : x, y, z], width, height, color, opacity, more: [...haze, 0], isFlat,
      cell: [left / SHEET.width, top / SHEET.height, cellWidth / SHEET.width, cellHeight / SHEET.height],
    });
  };
  const share = (color, k) => color.map((x) => x * k);

  for (const [name, tube] of Object.entries(tubes)) {
    // The sign of the entry always shines a little. The destinations wait in the half dark for what reaches them.
    const isEntry = name === 'entry', isModel = name.startsWith('model'), lit = (signs[name] || 0) * others;
    const waiting = isEntry ? 0.86 : (isModel ? 0.40 : mix(0.34, 0.50, scenes[2])) * others;
    const opacity = mix(waiting + (isModel ? 0.35 * offered : 0), 1, lit);
    write(tube.sign, [...signOf(tube), 0.1965], signEm, COLOR.sign, opacity, {
      haze: share(COLOR.signHaze, lit), isFlat: true,
    });
  }

  if (moment.list > 0.02) {
    const row = (name, i, em, color, opacity, haze) => write(
      name, [list.x - list.width / 2 + 0.030, list.y + list.height * (0.5 - LIST_ROWS[i]), 0.0665], em, color,
      moment.list * opacity, { haze, isFlat: true, isRow: true });
    row('documents', 0, list.em * 0.95, COLOR.heading, 0.92);
    ['search_documents', 'get_document', 'list_versions'].forEach((name, i) => {
      const own = i ? 0 : allowed, lit = Math.max(rows[i], own); // read by the ruby, or found on the list
      row(name, i + 1, list.em, COLOR.tool, mix(0.52, 1, lit),
        share(own > rows[i] ? COLOR.toolAllowed : COLOR.toolRead, lit));
    });
  }

  // The names of the requests are always as large on the screen, and on a narrow phone a little larger.
  const size = isWide ? 21.6 : 15.8 * mix(1, clamp(2.2 * aspect, 1, 1.36), phoneness(aspect));
  const em = size / unit, height = em * 1.62;
  for (const { tube, at, name, isLit, opacity, below = 0 } of moment.names) {
    if (opacity < 0.02) continue;
    const width = NAMES[name] * em + em * 1.05, [x, y] = inTube(tubes[tube], at);
    // Each stands beside its tube, where it covers nothing: below or above it, or to the left or the right.
    const over = TUBE.radius + 0.030 + height / 2, aside = TUBE.radius + 0.03 + width / 2;
    const [dx, dy] = (isWide ? {
      entry: [0, -over], modelA: [-0.09, over + 0.03], modelB: [-0.10, -(over + 0.03)],
      mcp: [-(TUBE.radius + 0.05 + width / 2), 0],
    } : {
      // In the later scenes the flap comes down there, and the name of a refused request goes right below it.
      entry: [-aside, scenes[0] < 0.5 ? -(0.095 + height / 2) * below : 0],
      modelA: [0.03, over + 0.03], modelB: [0.03, over + 0.03], mcp: [aside, 0],
    })[tube];
    const middle = [x + dx, y + dy, 0.170];
    words.push({
      at: middle, width, height, color: isLit ? COLOR.requestFrame : COLOR.refusedFrame, opacity,
      kind: QUAD.label, more: [width / 2, height / 2, em * 0.35, 0],
    });
    write(name, middle, em, isLit ? COLOR.request : COLOR.refused, opacity);
  }
  return words;
}

// The light that reaches each vertex of the engine, worked out once at the
// start: how much of the sky it sees and in which direction, and how much of
// each of the four large lamps. Two tables keep it, first for closed petals
// and then for open ones. The graphics processor fills them: for each
// direction it draws a picture of depths, and then every vertex as one point
// of the tables that looks into that picture.
import { M4 } from './mesh.js';
import { emptyTexture, surface } from './gl.js';
import { TABLE } from './shaders.js';

const DEPTHS = 1024;           // pixels of a side of the picture of depths
const REACH = 2.45;            // half of the space around the engine
const GOLDEN = 2.399963;       // the golden angle, which spreads points evenly
// The lamps: center, and half of the width and of the height (studio.js)
const LAMPS = [
  { center: [0.3, 4.3, 0.6], wide: [2.4, 0, 0], high: [0, 0, 1.3] },
  { center: [-5.0, 1.0, 2.2], wide: [0, 2.2, 0], high: [0.1, 0, 0.25] },
  { center: [4.9, 1.2, -0.4], wide: [0, 2.1, 0], high: [0, 0, 0.35] },
  { center: [0.75, 3.30, 5.6], wide: [3.1, 0, 0], high: [0, 0.75, -0.4] },
];

/**
 * Fills the tables `openness` and `reach`, `rows` rows for closed petals and
 * as many for open ones. setParts({ open }) moves the petals, and
 * draw(program, values, { points }) draws the engine.
 */
export function bake(gl, { depth, sight }, { openness, reach, rows, setParts, draw }) {
  const depthTexture = emptyTexture(gl, gl.DEPTH_COMPONENT24, DEPTHS, DEPTHS);
  const depths = surface(gl, DEPTHS, DEPTHS, { depthTexture });
  const tables = surface(gl, TABLE, rows * 2, { colors: [openness, reach] });
  tables.bind();
  gl.clearColor(0, 0, 0, 0);
  gl.clear(gl.COLOR_BUFFER_BIT);
  gl.blendFunc(gl.ONE, gl.ONE);
  const look = (uView, values) => {
    depths.bind();
    gl.enable(gl.DEPTH_TEST);
    gl.disable(gl.BLEND);
    gl.clear(gl.DEPTH_BUFFER_BIT);
    draw(depth, { uView });
    tables.bind();
    gl.disable(gl.DEPTH_TEST);
    gl.enable(gl.BLEND);
    draw(sight, { uView, uDepth: depthTexture, uTableSize: [TABLE, rows * 2], ...values }, { points: true });
  };

  for (const { open, uRow, directions, points } of [
    { open: 0, uRow: 0, directions: 110, points: 9 },
    { open: 1, uRow: rows, directions: 56, points: 6 },
  ]) {
    setParts({ open });
    for (let i = 0; i < directions; i++) { // of the sky, all around
      const y = 1 - 2 * (i + 0.5) / directions, r = Math.sqrt(1 - y * y), a = i * GOLDEN;
      const from = [r * Math.cos(a), y, r * Math.sin(a)], up = Math.abs(y) > 0.95 ? [1, 0, 0] : [0, 1, 0];
      const view = M4.multiply(M4.orthographic(REACH, 1, 7), M4.look(from.map((x) => x * 4), [0, 0, 0], up));
      look(view, { uFrom: from, uWeight: [4 / directions, 0, 0, 0], uIsLamp: 0, uRow });
    }
    LAMPS.forEach(({ center, wide, high }, lamp) => {
      for (let i = 0; i < points; i++) { // of the lamp
        const a = i * GOLDEN, r = Math.sqrt((i + 0.5) / points), s = r * Math.cos(a), t = r * Math.sin(a);
        const from = center.map((x, k) => x + wide[k] * s + high[k] * t), distance = Math.hypot(...from);
        const view = M4.multiply(
          M4.perspective(2 * Math.asin(REACH / distance), 1, distance - 2.5, distance + 2.5),
          M4.look(from, [0, 0, 0], lamp ? [0, 1, 0] : [0, 0, 1]),
        );
        look(view, { uFrom: from, uWeight: LAMPS.map((_, k) => (k === lamp ? 1 / points : 0)), uIsLamp: 1, uRow });
      }
    });
  }
  gl.disable(gl.BLEND);
  depths.dispose();
  tables.dispose();
  gl.deleteTexture(depthTexture);
}

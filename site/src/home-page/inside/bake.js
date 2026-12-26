// The light that reaches each vertex of the set, worked out once: how much of
// the sky it sees and in which direction, and how much of the large lamps.
// The graphics processor fills two tables with it, as for the engine
// (engine/bake.js): for each direction it draws a picture of depths, and then
// every vertex as one point of the tables that looks into that picture.
// Besides, it draws a map of the heights of the set, in which the pixels look
// for what stands in the way of their light (shaders.js, freeWay).
import { M4, unit } from '../engine/mesh.js';
import { emptyTexture, shrink, surface } from '../engine/gl.js';
import { TABLE } from './shaders.js';

const DEPTHS = 1024, HEIGHTS = 1024;       // pixels of a side of the picture of depths, and of the map of heights
const GOLDEN = 2.399963;                   // the golden angle, which spreads points evenly
const SKY = 60;                            // directions of the half of the sky in front of the set
// The directions of the lamps, by their places in the table: above, at the
// left, and in front. The one at the right is a part of the sky. Each is a
// patch of POINTS directions.
const LAMPS = [[0.05, 0.90, 0.43], [-0.895, 0.199, 0.398], null, [0.06, 0.62, 0.78]], POINTS = 8;

/**
 * Gives { openness, reach, heights } for a set. draw(program, values, {
 * points }) draws it, `count` vertices in all; `baked` is the square around
 * it, and `heightsAt` the part of it on the map (places.js).
 */
export function bake(gl, { depth, sight, heights: heightsOf }, { count, baked: { x, y, half }, heightsAt, draw }) {
  const uRows = Math.ceil(count / TABLE);
  const openness = emptyTexture(gl, gl.RGBA16F, TABLE, uRows), reach = emptyTexture(gl, gl.RGBA16F, TABLE, uRows);
  const depthTexture = emptyTexture(gl, gl.DEPTH_COMPONENT24, DEPTHS, DEPTHS);
  const depths = surface(gl, DEPTHS, DEPTHS, { depthTexture });
  const tables = surface(gl, TABLE, uRows, { colors: [openness, reach] });
  gl.disable(gl.CULL_FACE);
  gl.depthMask(true);
  gl.depthFunc(gl.LEQUAL);
  gl.blendFunc(gl.ONE, gl.ONE);
  tables.bind();
  gl.clearColor(0, 0, 0, 0);
  gl.clear(gl.COLOR_BUFFER_BIT);
  const look = (uFrom, uSky, uLamps) => {
    const up = Math.abs(uFrom[1]) > 0.95 ? [1, 0, 0] : [0, 1, 0];
    const eye = [x + uFrom[0] * 4.5, y + uFrom[1] * 4.5, uFrom[2] * 4.5];
    const uView = M4.multiply(M4.orthographic(half, 1, 8), M4.look(eye, [x, y, 0], up));
    depths.bind();
    gl.enable(gl.DEPTH_TEST);
    gl.disable(gl.BLEND);
    gl.clear(gl.DEPTH_BUFFER_BIT);
    draw(depth, { uView });
    tables.bind();
    gl.disable(gl.DEPTH_TEST);
    gl.enable(gl.BLEND);
    draw(sight, { uView, uDepth: depthTexture, uFrom, uSky, uLamps, uRows }, { points: true });
  };
  for (let i = 0; i < SKY; i++) {
    const z = (i + 0.5) / SKY, r = Math.sqrt(1 - z * z), a = i * GOLDEN;
    look([r * Math.cos(a), r * Math.sin(a), z], 2 / SKY, [0, 0, 0, 0]);
  }
  LAMPS.forEach((lamp, k) => {
    for (let i = 0; lamp && i < POINTS; i++) {
      const a = i * GOLDEN, r = 0.15 * Math.sqrt((i + 0.5) / POINTS);
      const from = [lamp[0] + r * Math.cos(a), lamp[1] + r * 0.5 * Math.sin(a), lamp[2] + r * Math.sin(a)];
      look(unit(from), 0, LAMPS.map((_, other) => (other === k ? 1 / POINTS : 0)));
    }
  });
  gl.disable(gl.BLEND);
  depths.dispose();
  tables.dispose();
  gl.deleteTexture(depthTexture);

  const heights = emptyTexture(gl, gl.R16F, HEIGHTS, HEIGHTS, { soft: true, levels: true });
  const map = surface(gl, HEIGHTS, HEIGHTS, { colors: [heights], depthFormat: gl.DEPTH_COMPONENT24 });
  const [left, bottom, width, height] = heightsAt;
  map.bind();
  gl.enable(gl.DEPTH_TEST);
  gl.clearColor(-0.9, 0, 0, 1); // deeper than everything
  gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
  draw(heightsOf, {
    uView: [
      2 / width, 0, 0, 0,
      0, 2 / height, 0, 0,
      0, 0, -0.7, 0,
      -1 - 2 * left / width, -1 - 2 * bottom / height, 0, 1,
    ],
  });
  shrink(gl, heights);
  map.dispose();
  return { openness, reach, heights };
}

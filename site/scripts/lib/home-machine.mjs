// Checks of solid shapes, and a small renderer of triangles, for the test of
// the engine whose pictures the home page shows (test-home-engine.mjs).
import assert from 'node:assert/strict';
import { M4, Mesh, VERTEX, cross, dot } from '../../art/engine/model/mesh.js';

export const near = (got, want, tolerance, what) =>
  assert.ok(Math.abs(got - want) <= tolerance, `${what}: ${got}, not ${want}`);
export const minus = (a, b) => a.map((x, i) => x - b[i]);

// ---- Solid shapes ----

/** Three numbers of the vertex i: its place or, from 3 on, its normal */
export const at3 = ({ vertices }, i, offset = 0) =>
  [...vertices.subarray(i * VERTEX + offset, i * VERTEX + offset + 3)];
/** The corners of each triangle */
export const triangles = function* ({ indices }) {
  for (let t = 0; t < indices.length; t += 3) yield [indices[t], indices[t + 1], indices[t + 2]];
};
/**
 * Every triangle looks to the side of the normals of its corners. A narrow
 * outline can fold over itself when it shrinks. The triangles of the fold
 * look the other way, and nobody sees them, because others that look the
 * right way cover them in the same plane.
 */
export function looksOutwards(data, what) {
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
/** Every edge has a triangle on both sides, and the solid holds a volume, which this gives. */
export function isClosed(data, what) {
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
  return volume;
}
/** The triangles of what `make` builds */
export const solid = (make) => {
  const m = new Mesh();
  make(m);
  return m.data();
};

/**
 * Draws triangles into a small picture, and counts the pixels that show the
 * front of one and the back of one. `matrix` is that of the camera. Each of
 * the solids has its triangles, `data`, and its `places`: placeOf(part) gives
 * the matrix of a part, and moved(point, vertex) moves a point before.
 */
export function seen(matrix, solids, width, height) {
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

// The ruby: a round brilliant whose table faces the reader. It is a convex
// solid, so its facets are planes.
import { cross, dot } from './mesh.js';

const DEGREES = Math.PI / 180;

/**
 * The planes of the facets, [nx, ny, nz, distance from the center], for a
 * stone with the radius 1. The angles and the size of the table are those of
 * a common brilliant cut: the table, then for each of the eight sides a main
 * facet and a star facet in front, and a main facet and two slim ones behind.
 */
export function facets() {
  const planes = [[0, 0, 1, 0.315]];
  // A plane tilted away from the axis, through the point (radius, z) of its
  // direction. front is 1 for the crown, -1 for the pavilion.
  const put = (direction, tilt, front, radius, z) => {
    const x = Math.sin(tilt * DEGREES) * Math.cos(direction), y = Math.sin(tilt * DEGREES) * Math.sin(direction);
    const nz = front * Math.cos(tilt * DEGREES);
    planes.push([x, y, nz, x * radius * Math.cos(direction) + y * radius * Math.sin(direction) + nz * z]);
  };
  for (let i = 0; i < 8; i++) {
    const main = i * Math.PI / 4, between = main + Math.PI / 8;
    put(main, 34.5, 1, 1, 0.02);
    put(between, 21, 1, 0.545, 0.315);
    put(main, 40.8, -1, 1, -0.02);
    put(between - 0.19, 42.6, -1, 0.985, -0.02);
    put(between + 0.19, 42.6, -1, 0.985, -0.02);
  }
  return planes;
}

/** Adds the faces of the stone to a mesh: each facet, cut by all others. */
export function addRuby(mesh, planes, radius) {
  planes.forEach((plane, i) => {
    const normal = plane.slice(0, 3);
    const along = cross(Math.abs(normal[2]) < 0.9 ? [0, 0, 1] : [1, 0, 0], normal), length = Math.hypot(...along);
    const u = along.map((x) => x / length), v = cross(normal, u);
    let face = [[-4, -4], [4, -4], [4, 4], [-4, 4]];
    planes.forEach((other, j) => {
      if (j === i || !face.length) return;
      const [a, b] = [dot(other, u), dot(other, v)], c = other[3] - dot(other, normal) * plane[3];
      const inside = ([x, y]) => c - a * x - b * y, cut = [];
      face.forEach((p, k) => {
        const q = face[(k + 1) % face.length], fp = inside(p), fq = inside(q);
        if (fp >= 0) cut.push(p);
        if (fp * fq < 0) {
          const t = fp / (fp - fq);
          cut.push([p[0] + (q[0] - p[0]) * t, p[1] + (q[1] - p[1]) * t]);
        }
      });
      face = cut;
    });
    if (face.length < 3) return;
    const ids = face.map(([x, y]) =>
      mesh.vertex([0, 1, 2].map((k) => (normal[k] * plane[3] + u[k] * x + v[k] * y) * radius), normal));
    for (let k = 1; k < ids.length - 1; k++) mesh.triangle(ids[0], ids[k], ids[k + 1]);
  });
}

/**
 * How strongly a facet shines when the stone is lit: only three facets of its
 * point do, and all others show them.
 */
export const SHINE = { 33: 1.0, 30: 0.70, 28: 0.42 };

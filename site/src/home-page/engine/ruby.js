// The ruby: a round brilliant whose table faces the reader. It is a convex
// solid, so its facets are planes, and the shader follows a ray through it
// with nothing but their equations.
import { cross, dot } from './mesh.js';
import { RUBY_NAMES } from './paint.js';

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

// The shader needs studio.js before it. In it, the stone has the radius 1 and
// its center at the origin.
export const RUBY = RUBY_NAMES + /* glsl */`
const int FACETS = 41;
uniform vec4 uFacets[FACETS];

// The facet that a ray from o inside the stone meets: distance and number
vec2 nextFacet(vec3 o, vec3 d) {
  float t = 1e9, facet = -1.0;
  for (int i = 0; i < FACETS; i++) {
    float a = dot(uFacets[i].xyz, d);
    if (a > 1e-5) {
      float q = (uFacets[i].w - dot(uFacets[i].xyz, o)) / a;
      if (q < t) { t = q; facet = float(i); }
    }
  }
  return vec2(t, facet);
}

// The lamps that show in the stone: only the three large ones, above, in
// front (lower than for the paint) and at the left. The thin lines of light
// would break the facets up. left is the strength of the lamp at the left: on
// the outside of the stone it is weak, or a second white patch would stand
// beside the first.
float glint(vec3 P, vec3 R, vec2 blur, float lit, float left) {
  return (
      lamp(P, R, vec3(0.3, 4.3, 0.6) + uKey, vec3(0.0, -1.0, 0.0), vec3(1, 0, 0), vec2(2.9, 1.55), blur).y * 7.5
      + lamp(P, R, vec3(0.75, 3.30, 5.6) + uKey, vec3(-0.0437, -0.4810, -0.8756),
          vec3(0.9925, -0.1218, 0.0174), vec2(3.7, 0.98), blur).y * 6.5
    ) * lit
    + lamp(P, R, vec3(-5.0, 1.0, 2.2) + uKey * 0.5, vec3(0.9382, -0.0751, -0.3378),
        vec3(0.0707, 0.9972, -0.0254), vec2(2.6, 0.30), blur).y * 9.0 * left * mix(0.62, 1.0, lit);
}

// What the light that leaves the stone along R meets. In front, a room that
// is bright above, with the dark shape of the reader where R goes back along
// V; at the sides and behind, the gold that holds the stone.
vec3 surroundings(vec3 P, vec3 R, vec3 V, float lit) {
  float up = smoothstep(-0.55, 0.95, R.y - 0.30 * R.x);
  float reader = smoothstep(0.88, 0.985, dot(R, V));
  vec3 room = ROOM_IN_RUBY * (0.026 + 2.1 * up * up) * (1.0 - 0.92 * reader) * mix(0.10, 1.0, lit)
    + glint(P, R, vec2(0.05, 0.03), lit, 1.0) * 0.25;
  vec3 cup = CUP_IN_RUBY * (0.03 + 0.97 * smoothstep(-0.35, 0.85, R.y)) * mix(0.10, 0.44, lit);
  return mix(cup, room, smoothstep(0.02, 0.24, R.z));
}

// The color of the ruby where a ray d meets its surface at o with the normal
// n; P is that point in the studio. fire: how far the light in the stone is
// on, lit: how far the lamps are.
vec3 ruby(vec3 o, vec3 d, vec3 n, vec3 P, float fire, float lit) {
  float F = 0.077 + 0.923 * pow(1.0 - clamp(dot(-d, n), 0.0, 1.0), 5.0);  // what the surface reflects
  vec3 color = vec3(glint(P, reflect(d, n), vec2(0.05, 0.012), lit, 0.22) * F * 0.85);
  vec3 r = refract(d, n, 1.0 / 1.77);
  vec3 left = vec3(1.0 - F);  // the light that is still on its way
  vec3 p = o - n * 1e-3;
  float way = 0.0;
  const vec3 heart = vec3(0.0, 0.0, -0.22);
  // A strong light fills the whole stone, a weak one is a point deep in it.
  float haze = pow(fire, 2.0), point = pow(fire, 0.75);
  for (int i = 0; i < 7; i++) {
    vec2 next = nextFacet(p, r);
    if (next.x > 1e8) break;
    // The light in the stone, where the ray passes it. It shows in many facets.
    float near = clamp(dot(heart - p, r), 0.0, next.x);
    vec3 c = p + r * near - heart;
    float d2 = dot(c, c);
    color += left * exp(-DIMS_HEART * (way + near)) * (
      HAZE * 0.145 * haze * exp(-d2 * 7.5)
      + (BLOOM * 0.12 * exp(-d2 * 40.0) + HEART * 1.75 * exp(-d2 * 130.0)) * point
    );
    way += next.x;
    p += r * next.x;
    vec3 m = uFacets[int(next.y)].xyz;
    vec3 kept = exp(-DIMS_ROOM * way);
    // What leaves the stone here shows its surroundings; the rest goes on.
    vec3 leaving = refract(r, -m, 1.77);
    if (dot(leaving, leaving) > 0.0) {
      float Fi = 0.08 + 0.92 * pow(1.0 - clamp(dot(leaving, m), 0.0, 1.0), 5.0);
      color += left * kept * (1.0 - Fi) * surroundings(P, leaving, -d, lit) * 1.5;
      left *= Fi;
    }
    r = reflect(r, m);
    p += r * 1e-4;
  }
  return color;
}
`;

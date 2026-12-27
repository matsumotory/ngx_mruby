// Shapes: small vectors and matrices, outlines in a plane, and Mesh, which
// makes triangles from them. Right-handed: x to the right, y up, z towards
// the reader. Angles are in radians, and lengths in the unit of engine.js.
export const TAU = Math.PI * 2;

// ---- Numbers and vectors ----

export const mix = (a, b, k) => a + (b - a) * k;
export const clamp = (x, low = 0, high = 1) => Math.min(high, Math.max(low, x));
/** 0 up to `from`, 1 after `to`, and a soft start and end between them. */
export const smooth = (from, to, x) => {
  const t = clamp((x - from) / (to - from));
  return t * t * (3 - 2 * t);
};
export const dot = (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
export const cross = (a, b) => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];
export const unit = (a) => {
  const length = Math.hypot(a[0], a[1], a[2]) || 1;
  return [a[0] / length, a[1] / length, a[2] / length];
};
const add = (a, b) => [a[0] + b[0], a[1] + b[1], a[2] + b[2]];
const subtract = (a, b) => [a[0] - b[0], a[1] - b[1], a[2] - b[2]];
const scale = (a, k) => [a[0] * k, a[1] * k, a[2] * k];

// ---- Matrices: 16 numbers, column by column, as WebGL reads them ----

export const M4 = {
  identity: () => [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1],
  /** a after b */
  multiply(a, b) {
    const out = new Array(16);
    for (let column = 0; column < 4; column++) {
      for (let row = 0; row < 4; row++) {
        let sum = 0;
        for (let k = 0; k < 4; k++) sum += a[k * 4 + row] * b[column * 4 + k];
        out[column * 4 + row] = sum;
      }
    }
    return out;
  },
  chain: (...matrices) => matrices.reduce((a, b) => M4.multiply(a, b)),
  move: (x, y, z) => [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, x, y, z, 1],
  scale: (k) => [k, 0, 0, 0, 0, k, 0, 0, 0, 0, k, 0, 0, 0, 0, 1],
  rotateX(angle) {
    const c = Math.cos(angle), s = Math.sin(angle);
    return [1, 0, 0, 0, 0, c, s, 0, 0, -s, c, 0, 0, 0, 0, 1];
  },
  rotateY(angle) {
    const c = Math.cos(angle), s = Math.sin(angle);
    return [c, 0, -s, 0, 0, 1, 0, 0, s, 0, c, 0, 0, 0, 0, 1];
  },
  rotateZ(angle) {
    const c = Math.cos(angle), s = Math.sin(angle);
    return [c, s, 0, 0, -s, c, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1];
  },
  /**
   * A lens with the height `fov`. shiftX and shiftY move the center of the
   * picture (-1 to 1) without turning the camera, so upright lines stay
   * upright, like the shift lens of an architecture photographer.
   */
  perspective(fov, aspect, near, far, shiftX = 0, shiftY = 0) {
    const f = 1 / Math.tan(fov / 2);
    return [
      f / aspect, 0, 0, 0,
      0, f, 0, 0,
      -shiftX, -shiftY, (far + near) / (near - far), -1,
      0, 0, 2 * far * near / (near - far), 0,
    ];
  },
  /** A view without perspective, `half` to every side */
  orthographic: (half, near, far) => [
    1 / half, 0, 0, 0,
    0, 1 / half, 0, 0,
    0, 0, 2 / (near - far), 0,
    0, 0, (far + near) / (near - far), 1,
  ],
  /** From the world to a camera at `eye` that looks at `target` */
  look(eye, target, up = [0, 1, 0]) {
    const z = unit(subtract(eye, target)), x = unit(cross(up, z)), y = cross(z, x);
    return [
      x[0], y[0], z[0], 0,
      x[1], y[1], z[1], 0,
      x[2], y[2], z[2], 0,
      -dot(x, eye), -dot(y, eye), -dot(z, eye), 1,
    ];
  },
  point: (m, p) => [
    m[0] * p[0] + m[4] * p[1] + m[8] * p[2] + m[12],
    m[1] * p[0] + m[5] * p[1] + m[9] * p[2] + m[13],
    m[2] * p[0] + m[6] * p[1] + m[10] * p[2] + m[14],
  ],
  direction: (m, p) => [
    m[0] * p[0] + m[4] * p[1] + m[8] * p[2],
    m[1] * p[0] + m[5] * p[1] + m[9] * p[2],
    m[2] * p[0] + m[6] * p[1] + m[10] * p[2],
  ],
};

// ---- Outlines: closed, counterclockwise. A point is [x, y] for a corner,
// or [x, y, nx, ny] with its normal where it lies on a smooth curve. ----

/** Positive for a counterclockwise outline */
const signedArea = (outline) => {
  let sum = 0;
  outline.forEach((a, i) => {
    const b = outline[(i + 1) % outline.length];
    sum += a[0] * b[1] - b[0] * a[1];
  });
  return sum / 2;
};
/** The direction out of the outline, at the edge from a to b */
const edgeNormal = (a, b) => {
  const dx = b[0] - a[0], dy = b[1] - a[1], length = Math.hypot(dx, dy) || 1;
  return [dy / length, -dx / length];
};
const around = (count, start, point) => Array.from({ length: count }, (_, i) => point(start + i * TAU / count));

export const polygon = (sides, radius, start = 0) =>
  around(sides, start, (a) => [radius * Math.cos(a), radius * Math.sin(a)]);
export const circle = (radius, segments, start = 0) => around(segments, start, (a) => {
  const c = Math.cos(a), s = Math.sin(a);
  return [radius * c, radius * s, c, s];
});
export const mirrorX = (outline) => outline.map(([x, y]) => [-x, y]);

/**
 * A rectangle with its corners cut off. `cut` is one length, or one for each
 * corner: lower left, lower right, upper right, upper left.
 */
export function plate(width, height, cut = 0.06) {
  const [lowerLeft, lowerRight, upperRight, upperLeft] = Array.isArray(cut) ? cut : [cut, cut, cut, cut];
  const x = width / 2, y = height / 2, outline = [];
  const put = (px, py) => {
    const last = outline[outline.length - 1];
    if (!last || Math.hypot(last[0] - px, last[1] - py) > 1e-6) outline.push([px, py]);
  };
  put(-x + lowerLeft, -y);
  put(x - lowerRight, -y);
  put(x, -y + lowerRight);
  put(x, y - upperRight);
  put(x - upperRight, y);
  put(-x + upperLeft, y);
  put(-x, y - upperLeft);
  put(-x, -y + lowerLeft);
  return outline;
}

/** A rectangle with round corners of `segments` pieces each */
export function roundPlate(width, height, radius, segments = 6) {
  const outline = [], x = width / 2 - radius, y = height / 2 - radius;
  for (const [cx, cy, start] of [[x, -y, -90], [x, y, 0], [-x, y, 90], [-x, -y, 180]]) {
    for (let i = 0; i <= segments; i++) {
      const a = (start + 90 * i / segments) * Math.PI / 180, c = Math.cos(a), s = Math.sin(a);
      outline.push([cx + radius * c, cy + radius * s, c, s]);
    }
  }
  return outline;
}

/** `segments` + 1 points of a cubic Bézier curve from a to d */
export const bezier = (a, b, c, d, segments = 20) => Array.from({ length: segments + 1 }, (_, i) => {
  const t = i / segments, s = 1 - t;
  return [0, 1, 2].map((k) => s * s * s * a[k] + 3 * s * s * t * b[k] + 3 * s * t * t * c[k] + t * t * t * d[k]);
});

// Flat faces are drawn as if they bulged a little, so that the light runs
// across them: along the outline, and across the steps of a profile.
const BOW = 0.055, BEND = 0.11;

/** The outline, going around against the clock */
export const counterClockwise = (outline) => (signedArea(outline) < 0 ? outline.slice().reverse() : outline);

/**
 * The points of an outline with what an inset and the light need: the way
 * inwards per unit of inset (mx, my), the normals of the edges before and
 * after the point, and whether it lies on a smooth curve.
 */
function cornersOf(outline) {
  const points = counterClockwise(outline), count = points.length;
  return points.map((p, i) => {
    if (p.length > 2) {
      const normal = [p[2], p[3]];
      return { x: p[0], y: p[1], mx: p[2], my: p[3], before: normal, after: normal, round: true };
    }
    const e0 = edgeNormal(points[(i + count - 1) % count], p), e1 = edgeNormal(p, points[(i + 1) % count]);
    const k = Math.max(0.25, 1 + e0[0] * e1[0] + e0[1] * e1[1]);
    return {
      x: p[0], y: p[1], mx: (e0[0] + e1[0]) / k, my: (e0[1] + e1[1]) / k,
      before: [e0[0] - e0[1] * BOW, e0[1] + e0[0] * BOW],
      after: [e1[0] + e1[1] * BOW, e1[1] - e1[0] * BOW],
      round: false,
    };
  });
}

/** How far the outline can shrink before one of its edges turns over */
function insetLimit(corners) {
  let limit = 1e9;
  corners.forEach((a, i) => {
    const b = corners[(i + 1) % corners.length], dx = b.x - a.x, dy = b.y - a.y, length = Math.hypot(dx, dy);
    if (length < 1e-7) return;
    const rate = ((b.mx - a.mx) * dx + (b.my - a.my) * dy) / length;
    if (rate > 1e-6) limit = Math.min(limit, length / rate);
  });
  return limit * 0.985;
}

/** The outline, smaller by `distance` on every side (larger if negative) */
export const inset = (outline, distance) => {
  const corners = cornersOf(outline), d = Math.min(distance, insetLimit(corners));
  return corners.map((c) => [c.x - c.mx * d, c.y - c.my * d]);
};

/** Triangles that fill a polygon, as places in its list (ear clipping) */
function triangulate(points) {
  const left = points.map((_, i) => i), triangles = [];
  const turn = (a, b, c) => (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0]);
  let guard = 0;
  while (left.length > 3 && guard++ < 5000) {
    const at = left.findIndex((i1, k) => {
      const i0 = left[(k + left.length - 1) % left.length], i2 = left[(k + 1) % left.length];
      const a = points[i0], b = points[i1], c = points[i2];
      if (turn(a, b, c) <= 1e-12) return false;
      return !left.some((j) => {
        const p = points[j];
        return j !== i0 && j !== i1 && j !== i2 && turn(a, b, p) >= 0 && turn(b, c, p) >= 0 && turn(c, a, p) >= 0;
      });
    });
    if (at < 0) break;
    triangles.push(left[(at + left.length - 1) % left.length], left[at], left[(at + 1) % left.length]);
    left.splice(at, 1);
  }
  for (let k = 1; k < left.length - 1; k++) triangles.push(left[0], left[k], left[k + 1]);
  return triangles;
}

// ---- Triangles ----

/**
 * Numbers per vertex: position (3), normal (3), place on the sheet of decals
 * (2, -1 for none), material (paint.js), brightness, part, and 1 on a
 * rounded edge plus twice the number of the piece (engine.js).
 * The brightness is 0 deep in a gap and 1 on an open face: it stands for the
 * paint that an airbrush leaves out near an edge.
 */
export const VERTEX = 12;

const halfway = (a, b) => {
  const length = Math.hypot(a[0] + b[0], a[1] + b[1]) || 1;
  return [(a[0] + b[0]) / length, (a[1] + b[1]) / length];
};

export class Mesh {
  constructor() {
    this.numbers = [];
    this.indices = [];
    this.count = 0;
    // What the next vertices get: their place, material, part and piece
    this.matrix = M4.identity();
    this.material = 1;
    this.partId = 0;
    this.pieceId = 0;
    this.stack = [];
  }

  /** Runs `make` and takes back what it changed of place, material, part and piece. */
  group(make) {
    this.stack.push([this.matrix, this.material, this.partId, this.pieceId]);
    make(this);
    [this.matrix, this.material, this.partId, this.pieceId] = this.stack.pop();
    return this;
  }
  transform(matrix) {
    this.matrix = M4.multiply(this.matrix, matrix);
    return this;
  }
  move(x, y, z) { return this.transform(M4.move(x, y, z)); }
  rotateX(angle) { return this.transform(M4.rotateX(angle)); }
  rotateY(angle) { return this.transform(M4.rotateY(angle)); }
  rotateZ(angle) { return this.transform(M4.rotateZ(angle)); }
  /** From here on, z goes where y went: a profile rises upwards. */
  upright() { return this.rotateX(-Math.PI / 2); }
  paint(material) {
    this.material = material;
    return this;
  }
  part(id) {
    this.partId = id;
    return this;
  }
  piece(id) {
    this.pieceId = id;
    return this;
  }

  /** Adds a vertex and gives its number. */
  vertex(position, normal, u = -1, v = -1, brightness = 1, rounded = 0) {
    const p = M4.point(this.matrix, position), n = unit(M4.direction(this.matrix, normal));
    const mark = rounded + 2 * this.pieceId;
    this.numbers.push(p[0], p[1], p[2], n[0], n[1], n[2], u, v, this.material, brightness, this.partId, mark);
    return this.count++;
  }
  triangle(a, b, c) { this.indices.push(a, b, c); }
  quad(a, b, c, d) { this.indices.push(a, b, c, a, c, d); }

  /**
   * Raises an outline along a profile: [inset, z, brightness, rounded,
   * material] for each step, from the outside below to the inside above.
   * `rounded` joins the normals of this step with those of its neighbors,
   * and `material` is that of this step only.
   *
   * Options: `uv(x, y, end)` gives the place on the sheet of decals for the
   * faces that look up; `crown` bulges those faces around (0, cy); `top` and
   * `bottom` close the ends (only the top by default); `seam` gives the end
   * of the way around its own vertices, where uv jumps; `lathe` lets the
   * inset pass the center; and `bend` is how much flat steps seem to bulge.
   */
  loft(outline, profile, options = {}) {
    const { uv, crown = 0, cy = 0, top = true, bottom = false, seam, lathe, bend = BEND } = options;
    const corners = cornersOf(outline), steps = profile.length - 1, limit = lathe ? 1e9 : insetLimit(corners);
    const placed = (corner, distance) => {
      const d = Math.min(distance, limit);
      return [corner.x - corner.mx * d, corner.y - corner.my * d];
    };
    const brightness = (j) => profile[j][2] ?? 1;

    // The normal of each step, as [out of the outline, up]
    const facing = [];
    for (let j = 0; j < steps; j++) {
      const outwards = profile[j][0] - profile[j + 1][0], up = profile[j + 1][1] - profile[j][1];
      const length = Math.hypot(outwards, up) || 1;
      facing.push([up / length, -outwards / length]);
    }
    const rounded = (j) => j >= 0 && j < steps && !!profile[j + 1][3];
    // A flat step, bent a little towards the next one at its end, or towards
    // the one before it at its start
    const bent = (j, atEnd) => {
      const own = facing[j], other = facing[atEnd ? j + 1 : j - 1] || own;
      return halfway([own[0] * (1 - bend), own[1] * (1 - bend)], [other[0] * bend, other[1] * bend]);
    };
    const startNormal = (j) => {
      if (!rounded(j)) return bent(j, false);
      if (j === 0) return facing[j];
      return rounded(j - 1) ? halfway(facing[j - 1], facing[j]) : bent(j - 1, true);
    };
    const endNormal = (j) => {
      if (!rounded(j)) return bent(j, true);
      if (j === steps - 1) return facing[j];
      return rounded(j + 1) ? halfway(facing[j], facing[j + 1]) : bent(j + 1, false);
    };

    for (let j = 0; j < steps; j++) {
      const from = profile[j], to = profile[j + 1];
      if (Math.hypot(from[0] - to[0], from[1] - to[1]) < 1e-6) continue;
      const normals = [startNormal(j), endNormal(j)], isRounded = rounded(j) ? 1 : 0;
      const looksUp = facing[j][1] > 0.5, bulge = looksUp ? crown : 0, material = this.material;
      if (to[4]) this.material = to[4];
      // A vertex at the start (0) or the end (1) of the step
      const make = (corner, side, end, wayAround) => {
        const [distance, z] = profile[j + end], [x, y] = placed(corner, distance), [out, up] = normals[end];
        const place = uv && looksUp ? uv(x, y, wayAround) : [-1, -1];
        const normal = [side[0] * out + bulge * x, side[1] * out + bulge * (y - cy), up];
        return this.vertex([x, y, z], normal, place[0], place[1], brightness(j + end), isRounded);
      };
      const ring = corners.map((corner) => {
        const after = [make(corner, corner.after, 0), make(corner, corner.after, 1)];
        if (corner.round) return { before: after, after };
        return { before: [make(corner, corner.before, 0), make(corner, corner.before, 1)], after };
      });
      corners.forEach((_, i) => {
        const next = (i + 1) % corners.length;
        let end = ring[next].before;
        if (seam && !next) end = [0, 1].map((side) => make(corners[0], corners[0].before, side, true));
        this.quad(ring[i].after[0], end[0], end[1], ring[i].after[1]);
      });
      this.material = material;
    }

    const lid = (step, up) => {
      const [distance, z] = profile[step], points = corners.map((corner) => placed(corner, distance));
      const ids = points.map(([x, y]) => {
        const place = up > 0 && uv ? uv(x, y) : [-1, -1];
        const normal = [up > 0 ? crown * x : 0, up > 0 ? crown * (y - cy) : 0, up];
        return this.vertex([x, y, z], normal, place[0], place[1], brightness(step));
      });
      const list = triangulate(points);
      for (let k = 0; k < list.length; k += 3) {
        const [a, b, c] = [ids[list[k]], ids[list[k + 1]], ids[list[k + 2]]];
        if (up > 0) this.triangle(a, b, c);
        else this.triangle(a, c, b);
      }
    };
    if (top) lid(steps, 1);
    if (bottom) lid(0, -1);
    return this;
  }

  /**
   * A painted plate from z0 to z1: its sides, a rounded edge, and a face
   * that gets brighter from the edge inwards over `grad`. With `slope`,
   * [width, drop], a slanted face runs around the outside.
   */
  slab(outline, z0, z1, edge = 0.01, options = {}) {
    const { grad = 0.08, slope } = options, profile = [[0, z0, 0.1]];
    if (slope) {
      const [width, drop] = slope;
      profile.push(
        [0, z1 - drop - edge, 0.25],
        [edge * 0.7, z1 - drop, 0.35, 1],
        [edge * 0.7 + width * 0.5, z1 - drop * 0.5, 1],
        [edge * 0.7 + width, z1, 0.35],
        [edge * 1.7 + width, z1 + edge * 0.2, 0.25, 1],
        [edge * 1.7 + width + grad, z1 + edge * 0.2, 1],
      );
    } else profile.push([0, z1 - edge, 0.25], [edge, z1, 0.25, 1], [edge + grad, z1, 1]);
    return this.loft(outline, profile, options);
  }

  /** Turns [radius, z, brightness, rounded] around the z axis, open at both ends. */
  lathe(profile, segments = 48, options = {}) {
    const radius = Math.max(...profile.map((step) => step[0]));
    const steps = profile.map((step) => [radius - step[0], step[1], step[2] ?? 1, step[3]]);
    return this.loft(circle(radius, segments, options.start || 0), steps, { top: false, lathe: true, ...options });
  }

  /** A tube along a list of points, `radius` thick */
  tube(points, radius, segments = 10) {
    const last = points.length - 1, first = unit(subtract(points[1], points[0]));
    let side = unit(cross(Math.abs(first[1]) < 0.9 ? [0, 1, 0] : [1, 0, 0], first)), previous = null;
    points.forEach((point, i) => {
      const along = unit(subtract(points[Math.min(last, i + 1)], points[Math.max(0, i - 1)]));
      side = unit(subtract(side, scale(along, dot(side, along))));
      const other = cross(along, side), ring = [];
      for (let k = 0; k < segments; k++) {
        const a = k * TAU / segments, out = add(scale(side, Math.cos(a)), scale(other, Math.sin(a)));
        ring.push(this.vertex(add(point, scale(out, radius)), out));
      }
      if (previous) {
        for (let k = 0; k < segments; k++) {
          const next = (k + 1) % segments;
          this.quad(previous[k], previous[next], ring[next], ring[k]);
        }
      }
      previous = ring;
    });
    return this;
  }

  /**
   * A bolt with a hexagonal head on a washer, `washer` times as wide (0: no
   * washer). The head is slightly round: a flat one would flash as a whole
   * when the light meets its angle.
   */
  bolt(x, y, z, radius = 0.02, height = 0.014, { turn = 0.3, washer = 1.45 } = {}) {
    return this.group((m) => {
      const wide = radius * washer;
      m.move(x, y, z);
      if (washer) {
        m.lathe([
          [wide, 0, 0.6], [wide, height * 0.25, 0.8], [wide * 0.94, height * 0.34, 1, 1],
          [radius * 0.8, height * 0.34, 0.5],
        ], 14);
      }
      const head = [[0, height * 0.3, 0.7], [0, height, 1], [radius * 0.16, height * 1.16, 1, 1]];
      m.loft(polygon(6, radius, turn), head, { crown: 0.24 / radius });
    });
  }

  /** A screw with a round head of `count` sides and a hexagonal hole */
  socketScrew(x, y, z, radius = 0.02, height = 0.016, count = 18) {
    return this.group((m) => {
      const edge = radius * 0.16, floor = height * 0.35, mouth = radius * 0.62;
      m.move(x, y, z);
      m.lathe([[radius, 0, 0.6], [radius, height - edge, 1], [radius - edge, height, 1, 1], [mouth, height, 1]], count);
      const hexagon = Array.from({ length: count }, (_, i) => {
        const a = i * TAU / count, sixth = TAU / 6, fromMiddle = ((a % sixth) + sixth) % sixth - sixth / 2;
        const distance = radius * 0.44 * Math.cos(sixth / 2) / Math.cos(fromMiddle);
        return [distance * Math.cos(a), distance * Math.sin(a)];
      });
      const ring = (points, depth, normal, brightness) =>
        points.map(([px, py]) => m.vertex([px, py, depth], normal(px, py), -1, -1, brightness));
      const up = () => [0, 0, 1], inwards = (px, py) => [-px, -py, 0];
      const outer = ring(circle(mouth, count), height, up, 1), inner = ring(hexagon, height, up, 0.6);
      const wallTop = ring(hexagon, height, inwards, 0.5), wallFoot = ring(hexagon, floor, inwards, 0);
      const ground = ring(hexagon, floor, up, 0.1), center = m.vertex([0, 0, floor], [0, 0, 1], -1, -1, 0.2);
      for (let i = 0; i < count; i++) {
        const next = (i + 1) % count;
        m.quad(outer[i], outer[next], inner[next], inner[i]);
        m.quad(wallTop[i], wallTop[next], wallFoot[next], wallFoot[i]);
        m.triangle(ground[i], ground[next], center);
      }
    });
  }

  /** What the graphics processor gets */
  data() {
    return {
      vertices: new Float32Array(this.numbers),
      indices: new Uint32Array(this.indices),
      count: this.count,
      triangles: this.indices.length / 3,
    };
  }
}

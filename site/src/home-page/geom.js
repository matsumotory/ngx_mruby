// The gray lines of the first picture (site/DESIGN.md, "The pictures of the
// home page"). The build draws the still picture with these functions
// (art.mjs), and the browser moves the lines with the same ones (play.js),
// so the motion always ends in the still picture.
// u runs with the requests, w across them, and the ring is at 0. p is 0 for
// the tangle and 1 for the lines that the ring has put in order.
const smooth = (x) => (x = Math.min(1, Math.max(0, x)), x * x * (3 - 2 * x));
function strand(c, i, p) {
  // i is the place in the ring, j the place on the side of the senders.
  const n = c.n, j = (i * c.q + 3) % n, points = [];
  const from = (j / (n - 1) - .5) * 2 * c.H, lane = (i / (n - 1) - .5) * 2 * c.R;
  const to = (i < n / 2 ? c.a : c.b) + ((i % (n / 2)) / (n / 2 - 1) - .5) * c.g;
  for (let k = 0; k <= c.k; k++) {
    const u = c.u0 + (c.u1 - c.u0) * k / c.k, d = Math.abs(u), x = (u - c.u0) / (c.u1 - c.u0);
    const wave = Math.sin(x * c.f + i * 2.4) * .6 + Math.sin(x * c.f * 1.9 + i * 1.1) * .4;
    // The tangle: every sender reaches its destination on its own way.
    const knot = from + (to - from) * smooth(x * 1.15 - .08) + wave * c.A * Math.min(1, (1 - x) * 5);
    // In order: parallel inside nginx, and apart again outside it.
    const s = u < 0 ? smooth((d - c.t) / c.l) : smooth((d - c.t) / (c.u1 - c.t));
    const tidy = lane + ((u < 0 ? knot : to) - lane) * s;
    const w = knot + (tidy - knot) * smooth(p * 1.6 - .6 * d / -c.u0);
    // Before nginx, no line runs through the names at the two edges.
    const clear = c.C + 260 * smooth((u + c.t + c.l) / c.l);
    points.push([u, clear * Math.tanh(w / clear)]);
  }
  return points;
}
function path(points, v) {
  const at = ([u, w]) => v ? Math.round(w) + ' ' + Math.round(u) : Math.round(u) + ' ' + Math.round(w);
  let d = 'M' + at(points[0]);
  for (let i = 1; i < points.length; i++) {
    const a = points[i - 2] || points[i - 1], b = points[i - 1], e = points[i], g = points[i + 1] || e;
    d += 'C' + at([b[0] + (e[0] - a[0]) / 6, b[1] + (e[1] - a[1]) / 6]) + ' ' + at([e[0] - (g[0] - b[0]) / 6, e[1] - (g[1] - b[1]) / 6]) + ' ' + at(e);
  }
  return d;
}
// n lines with a sender order of step q; H and R are half of the height of
// the tangle and of the lines in the ring, a and b the two destinations
// with a spread of g, k the segments, u0 to u1 the length, f and A the
// waves, t half of nginx, l the way into it, C the free height.
const WIDE = { n: 24, q: 7, H: 165, R: 66, a: -158, b: 158, g: 56, k: 26, u0: -1000, u1: 408, f: 11, A: 92, t: 150, l: 330, C: 142 };
const TALL = { n: 16, q: 5, H: 120, R: 40, a: -121, b: 121, g: 84, k: 14, u0: -190, u1: 128, f: 7, A: 46, t: 52, l: 96, C: 82 };
export { smooth, strand, path, WIDE, TALL };

// Curves of the film: smooth ways through given points, and small helpers.
export const clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x));
export const mix = (a, b, k) => a + (b - a) * k;
export const smooth = (a, b, x) => {
  const k = clamp((x - a) / (b - a));
  return k * k * (3 - 2 * k);
};

/**
 * A smooth function through [x, y] points, both rising. It never turns back
 * between them, so it has an inverse: through the same points as [y, x], the
 * way back is not quite the same, and `inverse` searches for it instead.
 */
export function through(points) {
  const n = points.length, h = [], d = [], m = Array(n).fill(0);
  for (let i = 0; i < n - 1; i++) {
    h[i] = points[i + 1][0] - points[i][0];
    d[i] = (points[i + 1][1] - points[i][1]) / h[i];
  }
  m[0] = d[0];
  m[n - 1] = d[n - 2];
  for (let i = 1; i < n - 1; i++) {
    const a = 2 * h[i] + h[i - 1], b = h[i] + 2 * h[i - 1];
    m[i] = d[i - 1] * d[i] <= 0 ? 0 : (a + b) / (a / d[i - 1] + b / d[i]);
  }
  const at = (x) => {
    if (x <= points[0][0]) return points[0][1];
    if (x >= points[n - 1][0]) return points[n - 1][1];
    let i = 0;
    while (x > points[i + 1][0]) i++;
    const u = (x - points[i][0]) / h[i], v = 1 - u;
    return points[i][1] * (1 + 2 * u) * v * v + m[i] * h[i] * u * v * v
      + points[i + 1][1] * u * u * (3 - 2 * u) - m[i + 1] * h[i] * u * u * v;
  };
  const inverse = (y) => {
    let [low, high] = [points[0][0], points[n - 1][0]];
    for (let i = 0; i < 40; i++) {
      const middle = (low + high) / 2;
      if (at(middle) < y) low = middle;
      else high = middle;
    }
    return (low + high) / 2;
  };
  return { at, inverse, first: points[0], last: points[n - 1] };
}

// The engine has the same three in engine/mesh.js. The way down starts
// before the engine is loaded, so it does not take them from there.
export const clamp = (x, low = 0, high = 1) => Math.min(high, Math.max(low, x));
export const mix = (a, b, k) => a + (b - a) * k;
/** From 0 to 1 between two values of x, without a jerk at either */
export const smooth = (from, to, x) => {
  const t = clamp((x - from) / (to - from));
  return t * t * (3 - 2 * t);
};

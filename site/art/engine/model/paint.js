// The paints of the machine, and the colors of its red light. No other file of
// the model writes a color.

/** The number of each material in the vertices */
export const MATERIAL = {
  armor: 1, gold: 2, accent: 3, frame: 4, copper: 5, silver: 6, black: 7, trim: 9, red: 10, rubber: 11, pipe: 12,
};
export const MATERIALS = 13;

// ---- Paints ----
//
// A paint is what an airbrush leaves on a model: a silver ground, a colored
// layer over it and a clear coat on top. Eight numbers describe it:
//   0-2  the color, as the share of red, green and blue light that comes back
//   3    the roughness of the silver ground, 0 (a mirror) to 1
//   4    the clear coat, 0 (none) to 1
//   5    the very wide reflection of the grains of metal
//   6    how well the single grains show
//   7    how much the color deepens where the light crosses it aslant
const COMMON = {
  copper: [0.54, 0.200, 0.072, 0.30, 0.35, 0.8, 0.4, 0.4],
  silver: [0.80, 0.80, 0.83, 0.20, 0.25, 0.8, 0.2, 0],
  black: [0.022, 0.023, 0.027, 0.36, 0.55, 0.9, 0.2, 0],
  // Where the red light leaves the machine. It is red in every scheme.
  red: [0.62, 0.022, 0.012, 0.30, 1.0, 1.0, 0.6, 2.7],
  rubber: [0.018, 0.018, 0.020, 0.46, 0.50, 1.0, 0, 0],
  pipe: [0.235, 0.098, 0.044, 0.33, 0.40, 0.8, 0.4, 0.3],
};
/** The three schemes. The page opens in midnight. `inks` are the two colors of the decals. */
export const SCHEMES = {
  midnight: {
    ...COMMON,
    armor: [0.0135, 0.034, 0.108, 0.31, 1.0, 0.80, 0.9, 2.2],
    gold: [0.86, 0.56, 0.155, 0.27, 0.55, 0.9, 0.3, 0.8],
    accent: [0.40, 0.130, 0.47, 0.32, 0.9, 0.9, 0.8, 1.6],
    frame: [0.150, 0.140, 0.126, 0.34, 0.35, 0.85, 0.5, 0],
    trim: [0.0070, 0.0125, 0.036, 0.32, 1.0, 0.80, 0.9, 2.2],
    inks: ['#e9edf2', '#dcb650'],
  },
  gunmetal: {
    ...COMMON,
    armor: [0.30, 0.315, 0.345, 0.37, 0.75, 0.95, 1.0, 0.3],
    gold: [0.80, 0.37, 0.165, 0.28, 0.45, 0.9, 0.3, 0.3],
    accent: [0.62, 0.55, 0.030, 0.34, 0.8, 0.9, 0.4, 1.0],
    frame: [0.165, 0.168, 0.178, 0.36, 0.30, 0.85, 0.5, 0],
    black: [0.014, 0.036, 0.110, 0.32, 0.9, 0.9, 0.5, 1.8],
    trim: [0.012, 0.031, 0.105, 0.32, 1.0, 0.85, 0.8, 2.0],
    inks: ['#f2f3f2', '#e0592c'],
  },
  candy: {
    ...COMMON,
    armor: [0.60, 0.021, 0.011, 0.32, 1.0, 0.44, 0.9, 2.8],
    gold: [0.72, 0.60, 0.170, 0.28, 0.5, 0.9, 0.4, 0.8],
    accent: [0.008, 0.034, 0.190, 0.30, 1.0, 0.9, 1.0, 2.4],
    frame: [0.270, 0.250, 0.215, 0.34, 0.30, 0.85, 0.5, 0],
    trim: [0.0060, 0.0235, 0.122, 0.30, 1.0, 0.80, 1.0, 2.4],
    inks: ['#f4f1ea', '#f0d780'],
  },
};

const linear = (hex) => [1, 3, 5].map((i) => Math.pow(parseInt(hex.slice(i, i + 2), 16) / 255, 2.2));

/**
 * A scheme by the numbers of the materials: `color` holds the color and the roughness
 * of each material, `coat` the clear coat, the wide reflection, the grains
 * and the deepening, and `inks` the two inks.
 */
export function palette(name) {
  const scheme = SCHEMES[name], color = new Float32Array(MATERIALS * 4), coat = new Float32Array(MATERIALS * 4);
  for (const [material, id] of Object.entries(MATERIAL)) {
    color.set(scheme[material].slice(0, 4), id * 4);
    coat.set(scheme[material].slice(4), id * 4);
  }
  return { color, coat, inks: new Float32Array(scheme.inks.flatMap(linear)) };
}

// ---- Light ----

/** The red light that leaves the engine: a bright middle, and a glow around it. Only what the ruby lets through is red. */
export const BEAM = { middle: [1.0, 0.46, 0.50], glow: [0.95, 0.03, 0.10], mirrored: [1.0, 0.26, 0.37] };
export const RUBY_GLOW = [0.85, 0.03, 0.08];

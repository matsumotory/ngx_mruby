// The paints of the machine and every other color in its drawn pictures. No
// other file of the machine writes a color.

/** The number of each material in the vertices. 8 is the enamel inside the engine (ENAMEL). */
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

/** The two colors of the sample of each scheme on the page */
export const SAMPLES = {
  midnight: ['#22396a', '#d3b14e'],
  gunmetal: ['#8b8f98', '#c07440'],
  candy: ['#c72c18', '#1d3a86'],
};

// On the engine, the paints are a little different, so that it takes the
// place of its rendered picture without a jump: there, light also goes from
// one part to the other. `light` multiplies the color, and the rest replaces
// the number of the same name.
const ON_ENGINE = {
  frame: { light: 0.72, rough: 0.29, wide: 0.45 },
  rubber: { light: 0.45, rough: 0.32 },
  pipe: { light: 1, rough: 0.24, wide: 0.45 },
  copper: { light: 1, rough: 0.24 },
  gold: { light: 0.94, rough: 0.23 },
  silver: { light: 0.72, rough: 0.19, wide: 0.80 },
};
const ON_ENGINE_IN = {
  midnight: {},
  gunmetal: { armor: { light: 0.85, rough: 0.29, wide: 0.58, grains: 0.5 } },
  candy: {
    armor: { light: 0.80, wide: 0.34 },
    gold: { light: 1, rough: 0.23, color: [0.80, 0.575, 0.165] },
  },
};

const linear = (hex) => [1, 3, 5].map((i) => Math.pow(parseInt(hex.slice(i, i + 2), 16) / 255, 2.2));

/**
 * A scheme as the shaders read it: `color` holds the color and the roughness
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

/** The same for the engine, with its adjustments */
export function enginePalette(name) {
  const own = palette(name), { color, coat } = own;
  for (const [material, change] of Object.entries({ ...ON_ENGINE, ...ON_ENGINE_IN[name] })) {
    const at = MATERIAL[material] * 4;
    for (let i = 0; i < 3; i++) color[at + i] = (change.color ? change.color[i] : color[at + i]) * change.light;
    if (change.rough) color[at + 3] = change.rough;
    if (change.wide) coat[at + 1] = change.wide;
    if (change.grains) coat[at + 2] = change.grains;
  }
  return own;
}

// ---- Light ----

/** The materials and the colors of the studio by name, for the shaders */
export const PAINT_NAMES = Object.entries(MATERIAL)
  .map(([name, id]) => `const int ${name.toUpperCase()} = ${id};\n`).join('') + /* glsl */`
const vec3 WARM = vec3(1.0, 0.985, 0.96);       // the lamps above and in front
const vec3 COOL = vec3(0.88, 0.94, 1.0);        // the lamp at the left
const vec3 COOL_HAZE = vec3(0.86, 0.93, 1.0);   // the same, spread by the grains of metal
const vec3 RIM = vec3(0.92, 0.96, 1.0);         // what draws the edges from behind
const vec3 ROOM = vec3(0.985, 1.0, 1.03);       // the wall and the floor
const vec3 RUBY_LIGHT = vec3(1.0, 0.045, 0.085);
const vec3 RUBY_IN_GOLD = vec3(0.30, 0.012, 0.020);
const vec3 REQUEST_LIGHT = vec3(0.80, 0.90, 1.0);
`;
/** The same for the ruby: what a way of one radius in it takes away, and its light */
export const RUBY_NAMES = /* glsl */`
const vec3 DIMS = vec3(0.26, 2.7, 2.0);
const vec3 LIT_CUP = vec3(1.0, 0.13, 0.10);         // the gold that holds the stone, in its light
const vec3 ROOM_IN_RUBY = vec3(1.0, 0.97, 0.95);
const vec3 CUP_IN_RUBY = vec3(0.34, 0.105, 0.030);  // the same without it
// A facet that shines, from the edge of the stone (0) to its point (1)
vec3 litFacet(float deep) { return vec3(1.0, 0.05 + 0.40 * deep, 0.05 + 0.24 * deep); }
`;
/** And for the engine */
export const ENGINE_NAMES = /* glsl */`
// Between two schemes: a gray primer, then silver, each as the eight numbers of a paint
const vec4 PRIMER = vec4(0.23, 0.235, 0.25, 0.75), PRIMER_COAT = vec4(0.0, 0.8, 0.0, 0.0);
const vec4 GROUND = vec4(0.74, 0.75, 0.78, 0.27), GROUND_COAT = vec4(0.2, 0.9, 0.8, 0.0);
const vec3 DARK_INK = vec3(0.010, 0.012, 0.017);
const vec3 TRUMPET_TINT = vec3(1.7, 1.25, 0.9), TRUMPET_GLOW = vec3(0.23, 0.050, 0.008);
const vec3 RING_CARD = vec3(1.0, 0.97, 0.92);
const vec3 FIN_GLOW = vec3(0.020, 0.0175, 0.015);
`;

/**
 * The lines of light on the engine: a bright middle, and a glow around it. A
 * request is white, and only what the ruby lets through is red.
 */
export const BEAM = { middle: [1.0, 0.46, 0.50], glow: [0.95, 0.03, 0.10], mirrored: [1.0, 0.26, 0.37] };
export const RUBY_GLOW = [0.85, 0.03, 0.08];
export const REQUEST = { middle: [1, 1, 1], glow: [0.464, 0.522, 0.58] };

// ---- Inside the engine (inside/), what the second act has besides ----

/** White enamel, the plates of the flaps with a status: the same in every scheme */
export const ENAMEL = 8;
const ENAMEL_PAINT = { color: [0.66, 0.65, 0.60, 0.42], coat: [0.20, 0.95, 0, 0] };
/** The paints there: those of the engine, and the enamel */
export function insidePalette(name) {
  const own = enginePalette(name);
  own.color.set(ENAMEL_PAINT.color, ENAMEL * 4);
  own.coat.set(ENAMEL_PAINT.coat, ENAMEL * 4);
  return own;
}
/** The dark behind everything */
export const DARK = [0.004, 0.005, 0.006];

/** What shines there. A request is white, and red is left to what the ruby lets through. */
export const INSIDE_LIGHT = {
  request: [0.80, 0.90, 1.0],                          // REQUEST_LIGHT
  fromRuby: [1, 0.30, 0.36],                           // a request that has just left the ruby
  refused: [0.34, 0.37, 0.42],                         // its light has gone out: a ball of gray glass
  token: [1, 0.80, 0.42], answer: [1.0, 0.72, 0.30],   // the tokens of an answer, and the light around them
  sign: [1.0, 0.90, 0.76], signHaze: [1.0, 0.72, 0.40], // the destination that a request has reached
  ruby: [1.0, 0.045, 0.085],                           // RUBY_LIGHT
};
/** The words there: their letters, and the haze around those that are lit */
export const INSIDE_WORDS = {
  sign: [1, 0.97, 0.90], signHaze: [0.55, 0.34, 0.14],
  heading: [0.88, 0.70, 0.34], tool: [1, 0.98, 0.94], toolRead: [0.10, 0.12, 0.15], toolAllowed: [0.50, 0.32, 0.12],
  request: [0.96, 0.98, 1], requestFrame: [0.62, 0.68, 0.76],
  refused: [0.70, 0.73, 0.78], refusedFrame: [0.36, 0.39, 0.44],
};
/** What is printed or engraved there (inside/sheet.js) */
export const PRINT = {
  phase: '#e2bd58',                                    // the gold words on the panels
  status: '#0c1426',                                   // 403 and 429 on the enamel
  dial: '#efe9da', dialFaint: 'rgba(239, 233, 218, 0.80)', overLimit: '#d9a93f', limit: '#fff6e0',
  engraved: '#0b0b0d',                                 // the ring around the ruby
};
export const INSIDE_NAMES = /* glsl */`
const int ENAMEL = ${ENAMEL};
const vec3 HAND = vec3(0.85, 0.80, 0.70);              // the hand of the gauge in the light of its dial
const vec3 LINE_MIDDLE = vec3(1.0, 0.62, 0.64);        // the last red line
const vec3 LABEL = vec3(0.020, 0.023, 0.030);          // the plate behind the name of a request
`;

// The light of the photo studio, in GLSL: seven rectangular lamps and a band
// of light on the wall behind. The engine and the mechanism stand in the same
// light. The coordinates are those of the engine (engine.js).
import { PAINT_NAMES } from './paint.js';

export const STUDIO = PAINT_NAMES + /* glsl */`
uniform vec3 uKey;    // how far the pointer has moved the main lamps
uniform float uFill;  // the strength of the low lamp in front, which grows on the way in
uniform vec4 uTube;   // a tube of light that passes: height, slant, strength, progress
float shade = 1.0;    // what the dark behind the title leaves of the tube of light

// What a point P sees of a lamp along the ray R that its surface reflects.
// The lamp faces N and reaches size.x from its center to both sides along U,
// and size.y across. The result has two numbers: x is what the silver ground
// under the paint reflects and y what the clear coat does, each with its own
// blur per unit of distance. grade is the brightness at the two edges across
// U (of the lamp in front: above, then below), and soft blurs all edges.
vec2 gradedLamp(vec3 P, vec3 R, vec3 center, vec3 N, vec3 U, vec2 size, vec2 blur, vec2 grade, float soft) {
  float facing = dot(R, N);
  if (facing > -1e-3) return vec2(0.0);
  float t = dot(center - P, N) / facing;
  if (t <= 0.0) return vec2(0.0);
  vec3 hit = P + R * t - center;
  vec2 q = vec2(dot(hit, U), dot(hit, cross(N, U)));
  vec2 outside = abs(q) - size;
  vec2 b = blur * t + 0.012 + soft * 0.35 * min(size.x, size.y);
  vec2 ground = 1.0 - smoothstep(vec2(-b.x), vec2(b.x), outside);
  vec2 coat = 1.0 - smoothstep(vec2(-b.y), vec2(b.y), outside);
  vec2 g = q / size;
  // A blurred lamp is dimmer, but not by the whole of its spread.
  float spread = (size.x * size.y) / ((size.x + b.x) * (size.y + b.x));
  return vec2(ground.x * ground.y * mix(spread, 1.0, 0.15), coat.x * coat.y)
    * (1.0 - 0.42 * min(1.0, 0.5 * dot(g, g)))  // brighter in its middle
    * mix(grade.x, grade.y, smoothstep(-1.0, 1.0, g.y));
}
vec2 lamp(vec3 P, vec3 R, vec3 center, vec3 N, vec3 U, vec2 size, vec2 blur) {
  return gradedLamp(P, R, center, N, U, size, blur, vec2(1.0), 0.0);
}

// All lamps at P along R, for the silver ground and for the clear coat.
//   blur    as above
//   reach   how much of the large lamps reaches P: above, left, right, front
//   open    how open the direction of R is, for the ground and for the coat
//   lit     how far the main lamps are on
//   rim     how far the lamps that draw the outline are on
void studio(vec3 P, vec3 R, vec2 blur, vec4 reach, vec2 open, float lit, float rim, out vec3 ground, out vec3 coat) {
  vec2 top = lamp(P, R, vec3(0.3, 4.3, 0.6) + uKey, vec3(0.0, -1.0, 0.0), vec3(1, 0, 0),
    vec2(2.9, 1.55), blur) * 7.5;
  // In front and above: bright below and dim above, so that the names on the
  // plates stand on a plain dark paint.
  vec2 front = gradedLamp(P, R, vec3(0.75, 4.4, 5.6) + uKey, vec3(-0.0437, -0.481, -0.8756),
    vec3(0.9924, -0.1218, 0.0174), vec2(3.7, 0.98), blur, vec2(0.25, 1.5), 0.0) * 5.2;
  // A thin line of light for edges, pipes and petals. The more it blurs, the
  // dimmer it is, or small parts would sparkle.
  vec2 line = gradedLamp(P, R, vec3(0.4, 4.15, 3.1) + uKey, vec3(-0.0823, -0.8131, -0.5763),
    vec3(0.9966, -0.0671, -0.0476), vec2(6.0, 0.075), blur + vec2(0.0, 0.020), vec2(1.0, 1.0), 0.25) * 32.0;
  line.y *= 0.15 / (0.15 + blur.y * 4.6);
  vec2 low = lamp(P, R, vec3(0.6, -1.75, 5.8), vec3(0.0, 0.2873, -0.9578), vec3(1, 0, 0),
    vec2(3.4, 0.62), blur) * uFill;
  vec2 left = lamp(P, R, vec3(-5.0, 1.0, 2.2) + uKey * 0.5, vec3(0.9382, -0.0751, -0.3378),
    vec3(0.0707, 0.9972, -0.0254), vec2(2.6, 0.3), blur) * 12.15;
  vec2 right = lamp(P, R, vec3(4.9, 1.2, -0.4) + uKey * 0.5, normalize(vec3(-1.0, -0.08, 0.10)),
    vec3(0, 1, 0), vec2(2.5, 0.42), blur) * 7.0;
  // The band of light on the wall behind
  vec2 wall = vec2(
    smoothstep(-0.34, -0.04, R.y) * (1.0 - smoothstep(0.0, 0.30, R.y)),
    smoothstep(-0.16, -0.10, R.y) * (1.0 - smoothstep(-0.06, 0.20, R.y))
  ) * (1.0 - smoothstep(-0.35, 0.15, R.z)) * vec2(0.20, 0.30);
  // Behind and above: the edges that look up
  vec2 behind = gradedLamp(P, R, vec3(-0.4, 4.15, -5.2), vec3(0.0, -0.3714, 0.9285), vec3(1.0, 0.0, 0.0),
    vec2(4.2, 0.6), blur + vec2(0.14, 0.04), vec2(1.0, 1.0), 0.35) * 5.98;

  vec4 o = sqrt(max(reach, 0.0));  // a lamp that is half hidden still gives more than half
  ground = WARM * (top.x * o.x * lit + (front.x + line.x) * o.w * lit + low.x * lit)
    + COOL * left.x * o.y * rim + (right.x * o.z + behind.x) * rim + wall.x * rim;
  coat = WARM * (top.y + front.y + line.y + low.y) * lit
    + COOL * left.y * rim + (right.y * 0.55 + behind.y * 0.85) * rim + wall.y * rim;
  if (uTube.z > 0.0) {
    vec2 tube = lamp(P, R, vec3(0.0, uTube.x, 4.4), vec3(0, 0, -1), normalize(vec3(1.0, uTube.y, 0.0)),
      vec2(5.5, 0.20), blur);
    ground += tube.x * uTube.z * 1.8 * shade;
    coat += tube.y * uTube.z * 1.4 * shade;
  }
  ground *= open.x;
  coat *= open.y;
}

// The light of a direction L that a surface scatters around R: the larger
// the power, the narrower
float lobe(vec3 R, vec3 L, float power) { return pow(max(dot(R, L), 0.0), power); }

// Random numbers from 0 to 1 that stay the same for the same place
float random3(vec3 p) {
  p = fract(p * vec3(127.1, 311.7, 74.7));
  p += dot(p, p.yzx + 19.19);
  return fract((p.x + p.y) * p.z);
}
float random2(vec2 p) {
  vec3 q = fract(vec3(p.xyx) * 0.1031);
  q += dot(q, q.yzx + 33.33);
  return fract((q.x + q.y) * q.z);
}

// From light to the numbers of the screen, with a soft shoulder (a fit of
// the ACES film curve)
vec3 tone(vec3 c) {
  c = (c * (2.51 * c + 0.03)) / (c * (2.43 * c + 0.59) + 0.14);
  return pow(clamp(c, 0.0, 1.0), vec3(1.0 / 2.2));
}
// The grain of a film, around 0. It also hides the steps in dark gradients.
float grain(vec2 p) { return (random2(p) + random2(p + 71.7) - 1.0) * 0.8; }
`;

/** What a painted surface needs besides. It stands after STUDIO. */
export const PAINTED = /* glsl */`
// How far the direction R is inside the part of the sky that a point sees, a
// cone around open.xyz whose width follows from open.w; soft blurs its edge.
float cone(vec3 R, vec4 open, float soft) {
  float width = acos(sqrt(1.0 - clamp(open.w, 0.0, 0.999)));
  float angle = acos(clamp(dot(R, normalize(open.xyz + 1e-5)), -1.0, 1.0));
  return 1.0 - smoothstep(width - soft, width + soft, angle);
}
// The grains of metal in the paint, always about as large as a pixel
float grains(vec3 q, float size) {
  float l = log2(max(size, 1e-5) * 1.1), s = exp2(-floor(l));
  return mix(random3(floor(q * s + 0.37)), random3(floor(q * s * 0.5 + 0.37)), fract(l)) - 0.5;
}
`;

// The shaders of the engine, its floor and its lights. stage.js draws with
// them and sets the names that start with u; those that start with v go from
// the vertices to the pixels between them.
//
// In all of them P is a point in the studio, N its normal, V the direction to
// the eye, R that of the mirrored eye, and L that of a light.
import { FLOOR, OUTLET, PART, PIECE } from './engine.js';
import { ENGINE_NAMES, MATERIAL, MATERIALS } from './paint.js';
import { RUBY } from './ruby.js';
import { STUDIO } from './studio.js';

/** The width of the tables that hold two numbers of light for each vertex */
export const TABLE = 1024;

const PLACES = /* glsl */`
const float FLOOR = ${FLOOR.toFixed(3)};
const vec3 OUTLET = vec3(${OUTLET.map((x) => x.toFixed(3)).join(', ')});
const int WHEEL = ${PART.wheel}, BANK = ${PART.bank}, PETALS = ${PART.petal};
`;

// The vertices of all parts: position and normal, the place on the sheet of
// decals, and material, brightness, part and piece (mesh.js, VERTEX). A
// cylinder is one shape that is drawn four times; uStride is the distance
// between the parts of two cylinders, and 0 for everything else.
const INPUT = /* glsl */`
layout(location = 0) in vec3 position;
layout(location = 1) in vec3 normal;
layout(location = 2) in vec2 place;
layout(location = 3) in vec4 kind;
uniform sampler2D uParts;  // the matrix of each part, one row each
uniform int uFirst;        // the number of the first vertex in the tables of light
uniform int uVertices;     // the vertices of one cylinder
uniform int uStride;
mat4 partMatrix(int part) {
  return mat4(
    texelFetch(uParts, ivec2(0, part), 0), texelFetch(uParts, ivec2(1, part), 0),
    texelFetch(uParts, ivec2(2, part), 0), texelFetch(uParts, ivec2(3, part), 0)
  );
}
`;

const MACHINE_VERTEX = INPUT + PLACES + /* glsl */`
uniform mat4 uView;
uniform sampler2D uOpenness, uReach;  // of each vertex (bake.js): closed petals, and uRows further open ones
uniform int uRows;
uniform float uMirror;                // 1: draw what the floor shows
uniform float uOpen;                  // how far the petals are open
uniform float uSpin;                  // how fast the wheel turns
uniform vec2 uHeads[4], uFaceEnd;     // where the words of each head are, and the end of the first ones
uniform vec3 uMove;                   // the place of the second engine
uniform vec4 uApart[4];               // how far out the pieces of each cylinder are (engine.js, piecesApart)
out vec3 vPoint, vOwn;                // in the studio, and on the part itself
centroid out vec3 vNormal;
out vec2 vPlace;
out float vBrightness;
centroid out vec4 vOpenness, vReach;
flat out ivec3 vKind;                 // material, cylinder (-1: none), part

void main() {
  mat4 M = partMatrix(int(kind.z + 0.5) + gl_InstanceID * uStride);
  vec3 p = position, n = normal;
  if (uStride == 0 && int(kind.z + 0.5) == WHEEL) {
    // The teeth of a fast wheel blur into a ring.
    float r = length(position.xy), k = smoothstep(0.35, 0.95, uSpin);
    if (r > 1.075) {
      p.xy *= mix(1.0, 1.122 / r, k);
      if (abs(normal.z) < 0.5) n = mix(normal, vec3(position.xy / r, 0.0), k);
    }
  }
  if (uStride > 0 && int(kind.z + 0.5) == BANK) {
    // The engine comes apart. A lead gets longer, from its foot to the head.
    int piece = int(kind.w * 0.5 + 0.01);
    vec4 ways = uApart[gl_InstanceID];
    float k = int(kind.x + 0.5) == ${MATERIAL.pipe} ? (position.y - 0.06) / 1.30 : (position.y - 0.60) / 0.60;
    p.y += piece == ${PIECE.barrel} ? ways.x : piece == ${PIECE.head} ? ways.y
      : piece == ${PIECE.lead} ? ways.y * clamp(k, 0.0, 1.0) : piece == ${PIECE.gasket} ? ways.z : 0.0;
  }
  vec4 world = M * vec4(p, 1.0);
  vPoint = world.xyz;
  vNormal = mat3(M) * n;
  vOwn = position;
  vBrightness = kind.y;
  vKind = ivec3(int(kind.x + 0.5), uStride > 0 ? gl_InstanceID : -1, int(kind.z + 0.5));
  // Of a cylinder, only the front plate of the head has words of its own.
  vPlace = place;
  if (uStride > 0 && place.x >= 0.0 && place.x < uFaceEnd.x && place.y < uFaceEnd.y) vPlace += uHeads[gl_InstanceID];

  int id = uFirst + gl_InstanceID * uVertices + gl_VertexID;
  ivec2 closed = ivec2(id % ${TABLE}, id / ${TABLE}), open = closed + ivec2(0, uRows);
  vOpenness = mix(texelFetch(uOpenness, closed, 0), texelFetch(uOpenness, open, 0), uOpen);
  vReach = mix(texelFetch(uReach, closed, 0), texelFetch(uReach, open, 0), uOpen);
  if (uStride == 0 && int(kind.z + 0.5) == WHEEL) {
    // The baked shade stands still, so a turning wheel gets an even one.
    float k = smoothstep(0.0, 0.35, uSpin);
    vOpenness = mix(vOpenness, vec4(0.0, 0.0, 0.58, 0.58), k);
    vReach = mix(vReach, vec4(0.42, 0.45, 0.45, 0.60), k);
  }
  if (uMirror > 0.5) world.y = 2.0 * FLOOR - world.y;
  world.xyz += uMove;
  gl_Position = uView * world;
}`;

const LIGHTS = PLACES + /* glsl */`
uniform vec3 uEye;
uniform vec2 uSize;          // of the picture, in pixels
uniform float uFire;         // the light in the ruby
uniform float uBeam;         // the red light: 0.5 at the floor, 1 with its mirror image
uniform float uPulse;        // how strong the red light is
uniform float uShade;        // the dark towards the title, at the lower left
uniform float uDim;          // the brightness in a picture that is shown out of focus: up to 1 of the second
                             // engine, above 1 of what stands behind in the first one; 0: not such a picture
uniform vec4 uRequests[4];   // the white lights that go into the intakes, with their strength

// What the dark towards the title leaves of the light on the cylinder at the
// lower left
float darkness(vec3 P) { return 1.0 - uShade * 0.95 * smoothstep(0.10, 1.02, dot(P.xy, vec2(-0.72, -0.69))); }
// The corners of the picture are a little darker.
float vignette(vec2 pixel) {
  vec2 q = pixel / uSize - 0.5;
  return 1.0 - 0.55 * dot(q, q);
}
`;

const MACHINE_FRAGMENT = STUDIO + LIGHTS + ENGINE_NAMES + /* glsl */`
in vec3 vPoint, vOwn;
centroid in vec3 vNormal;
in vec2 vPlace;
in float vBrightness;
centroid in vec4 vOpenness, vReach;
flat in ivec3 vKind;
out vec4 pixel;
uniform vec4 uColor[${MATERIALS}], uCoat[${MATERIALS}];          // the paints (paint.js, palette)
uniform vec4 uNextColor[${MATERIALS}], uNextCoat[${MATERIALS}];  // those that a repaint goes to
uniform vec3 uInks[2], uNextInks[2];
uniform float uRepaint, uLoad, uMirror, uOpen, uExposure;
uniform sampler2D uSheet, uAir;                                  // the decals (decals.js)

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

void main() {
  vec3 P = vPoint;
  vec3 dx = dFdx(P), dy = dFdy(P), V = normalize(uEye - P), N = normalize(vNormal), nx = dFdx(N), ny = dFdy(N);
  vec2 ux = dFdx(vPlace), uy = dFdy(vPlace);
  int id = vKind.x, part = vKind.z;
  bool isCylinder = vKind.y >= 0;
  float nv = dot(N, V);
  if (nv < 0.02) { N = normalize(N + V * (0.02 - nv)); }  // no normal looks away from the eye
  float size = length(dx) + length(dy), air = mix(0.34, 1.0, smoothstep(0.0, 1.0, vBrightness)), groove = 0.0;
  vec3 ink = vec3(0.0);
  float inked = 0.0;

  // The lamps go on, and a new paint arrives, from the upper left (s = 0) to
  // the lower right (s = 1).
  float s = (2.0 - (P.y - 0.20 * P.x)) / 4.0;
  float lit = smoothstep(0.0, 0.09, uLoad * 1.34 - 0.17 - s), dark = darkness(P);
  float rim = mix(0.62, 1.0, lit) * mix(1.0, dark, 0.82);
  lit *= dark;
  shade = dark * dark;
  vec4 reach = max(vReach, 0.0);

  // Decals: the ink, and the slope of the grooves
  if (vPlace.x >= 0.0) {
    vec2 e = max(abs(ux) + abs(uy), vec2(1.0 / 2048.0));
    vec4 t = textureGrad(uSheet, vPlace, ux, uy);
    float du = textureGrad(uSheet, vPlace + vec2(e.x, 0.0), ux, uy).b
      - textureGrad(uSheet, vPlace - vec2(e.x, 0.0), ux, uy).b;
    float dv = textureGrad(uSheet, vPlace + vec2(0.0, e.y), ux, uy).b
      - textureGrad(uSheet, vPlace - vec2(0.0, e.y), ux, uy).b;
    groove = t.b;
    air = textureGrad(uAir, vPlace, ux, uy).r * mix(0.45, 1.0, smoothstep(0.0, 0.6, vBrightness));
    float det = ux.x * uy.y - ux.y * uy.x;
    vec3 tu = (dx * uy.y - dy * ux.y) * sign(det), tv = (dy * ux.x - dx * uy.x) * sign(det);
    N = normalize(N + 0.42 * smoothstep(0.5, 3.2, 0.0060 / (0.5 * size))
      * (du * tu / max(length(tu), 1e-12) + dv * tv / max(length(tv), 1e-12)));
    vec3 first = mix(uInks[0], uNextInks[0], uRepaint), second = mix(uInks[1], uNextInks[1], uRepaint);
    vec3 paint = mix(uColor[id].rgb, uNextColor[id].rgb, uRepaint);
    // White words would not stand out on a bright plate.
    if (id == ARMOR) first = mix(first, DARK_INK, smoothstep(0.18, 0.28, dot(paint, vec3(0.2126, 0.7152, 0.0722))));
    inked = clamp(t.r + t.g, 0.0, 1.0);
    ink = (first * t.r + second * t.g) / max(inked, 1e-3);
  }
  // Thin lines would sparkle, so the turn of the normal within a pixel blurs
  // the reflections, also that of a groove.
  nx = dFdx(N);
  ny = dFdy(N);

  vec4 color = uColor[id], coat = uCoat[id];
  bool isFin = id == SILVER && part == BANK, isBehind = part == WHEEL || id == PIPE;
  float near = clamp((uFill - 0.85) / 3.65, 0.0, 1.0);  // how near the camera is

  // A repaint: the old color, a gray primer, silver, and the new color
  float q = clamp((uRepaint * 1.45 - s) / 0.45, 0.0, 1.0), printed = 1.0;
  if (uRepaint > 0.0) {
    float k1 = smoothstep(0.0, 0.10, q), k2 = smoothstep(0.34, 0.46, q), k3 = smoothstep(0.72, 0.98, q);
    color = mix(mix(mix(color, PRIMER, k1), GROUND, k2), uNextColor[id], k3);
    coat = mix(mix(mix(coat, PRIMER_COAT, k1), GROUND_COAT, k2), uNextCoat[id], k3);
    printed = max(1.0 - k1, smoothstep(0.86, 1.0, q));
  }

  nv = clamp(dot(N, V), 0.0, 1.0);
  // The clear coat is never quite flat.
  vec3 R = reflect(-V, normalize(N + 0.0024 * coat.x
    * sin(vOwn.yzx * vec3(31.0, 27.0, 37.0) + 2.0 * sin(vOwn.zxy * vec3(13.0, 17.0, 11.0)))));
  float turn = min(0.80 * sqrt(dot(nx, nx) + dot(ny, ny)), 0.6), alpha = color.w * color.w;
  vec2 blur = vec2(1.35 * alpha + turn, 0.012 + turn);
  vec2 open = vec2(cone(R, vOpenness, 0.62), cone(R, vOpenness, 0.26));
  open = mix(vec2(0.05, 0.02), vec2(1.0), open);
  // A petal that opens would mirror the lamps right into the eye.
  bool isPetal = part >= PETALS && part < PETALS + 8;
  if (isPetal) open *= 1.0 - (id == ARMOR ? vec2(0.50, 0.74) : vec2(0.10, 0.45)) * smoothstep(0.0, 0.10, uOpen);
  bool isBand = id == GOLD && vPlace.x >= 0.0;  // the band with the words is matte
  if (isBand) blur.x += 0.10;
  vec3 ground, gloss;
  studio(P, R, blur, reach, open, lit, rim, ground, gloss);
  float openness = vOpenness.w;
  if (isBand && uDim == 0.0 && uMirror < 0.5) {
    // Fine lines along the ring spread the light outwards and inwards.
    vec3 across = vec3(normalize(vOwn.xy), 0.0) * 0.21, more, unused;
    ground *= 0.40;
    studio(P, reflect(-V, normalize(N + across)), blur, reach, open, lit, rim, more, unused);
    ground += more * 0.30;
    studio(P, reflect(-V, normalize(N - across)), blur, reach, open, lit, rim, more, unused);
    ground += more * 0.30;
  }

  // The very wide reflection of the grains of metal. Without it, a face that
  // looks at the reader would be black. The lamps above are weaker below.
  vec3 toTop = vec3(0.3, 4.3, 0.6) - P, toFront = vec3(0.2, 4.4, 5.6) - P;
  vec3 wide = WARM * lit * (
      14.0 / dot(toTop, toTop) * 0.80 * lobe(R, vec3(0.100, 0.953, 0.286), 2.0) * reach.x
      + 36.0 / dot(toFront, toFront) * 0.78 * lobe(R, vec3(0.028, 0.617, 0.786), 3.5) * reach.w
      + uFill * 0.10 * lobe(R, vec3(0.05, -0.29, 0.956), 5.0) * vOpenness.w
    )
    + COOL_HAZE * 0.34 * rim * lobe(R, vec3(-0.895, 0.199, 0.398), 4.0) * reach.y
    + 0.22 * rim * lobe(R, vec3(0.977, 0.206, -0.05), 4.0) * reach.z
    + WARM * lit * reach.w * 2.4 * lobe(R, normalize(vec3(0.4, 4.15, 3.1) - P), 11.0)
    + 0.022 * openness
    // the glow around the tube of light that passes
    + shade * uTube.z * 0.13 * exp(-pow((s - uTube.w) / 0.030, 2.0)) * (0.35 + 0.65 * openness) * (0.5 + 0.5 * R.z);
  // A weak wide light from below at the left, where the clear coat does not
  // mirror it to the eye: only the grains of the paint give it back.
  vec3 toLow = vec3(-4.2, -2.4, 4.6) - P;
  float low = lit * (1.0 - 0.75 * near) * (id == COPPER ? 3.0 : isFin ? 6.0 : 12.0) / dot(toLow, toLow)
    * max(dot(N, normalize(toLow)), 0.0) * (0.25 + 0.75 * vOpenness.w);
  wide += WARM * low;
  if (id == ARMOR) wide += 2.2 * rim * lobe(R, normalize(vec3(-0.4, 4.15, -5.2) - P), 9.0);
  // The front of the teeth is a little brighter than the wall behind them.
  if (part == WHEEL) {
    wide += (uDim > 1.0 ? 0.34 : 0.17) * rim * smoothstep(0.90, 1.0, N.z) * smoothstep(1.02, 1.10, length(P.xy));
  }
  // The back of an open petal looks down, and the floor lights it.
  if (isPetal && id != ARMOR) wide += uOpen * (0.10 + 0.34 * max(-R.y, 0.0)) * vOpenness.w;

  // The layers of the paint: the ground through the color, the ink, and the
  // clear coat with its sharp reflection
  if (id == GOLD || id == ACCENT) { ink *= 0.03; }  // there, words are engraved and filled
  float path = 1.0 / sqrt(1.0 - (1.0 - nv * nv) / 2.56);
  vec3 tint = pow(color.rgb, vec3(1.0 + (path - 1.0) * coat.w))
    * (isFin || part == WHEEL ? mix(0.66, 1.05, near) : 1.0);
  float grained = grains(vOwn, size) * coat.z;
  float F = 0.050 + 0.950 * pow(1.0 - nv, 5.0);
  vec3 under = tint * (ground + wide * coat.y * (isBand ? 0.72 : 1.0)) * air * (1.0 + 0.30 * grained)
    * (1.0 - 0.86 * groove);
  if (inked > 0.0) {
    // Ink scatters what falls on it, from wherever one looks.
    under = mix(under, ink * (
      0.22 * ground + 0.25 * wide
      + WARM * lit * (
        36.0 / dot(toFront, toFront) * 0.95 * max(dot(N, normalize(toFront)), 0.0) * reach.w
        + 14.0 / dot(toTop, toTop) * 0.45 * max(dot(N, normalize(toTop)), 0.0) * reach.x
      )
      + 0.55 * low + 0.03 * rim * openness
    ) * 0.80, inked * printed);
  }
  float polish = 1.0 - max(0.85 * groove, id == GOLD ? 0.97 * inked : 0.0);
  vec3 light = under * (1.0 - F * coat.x) * (1.0 - F * coat.x) + gloss * F * coat.x * polish / (1.0 + 1.6 * turn);
  if (id == COPPER || id == GOLD || id == SILVER) light += tint * gloss * 0.07 * polish;

  if (id == COPPER && isCylinder) {
    // In a trumpet the light goes from wall to wall and becomes redder.
    float deep = (1.0 - smoothstep(0.35, 0.98, vBrightness)) * (vKind.y < 2 ? 1.0 : 0.30);
    light = light * mix(vec3(1.0), TRUMPET_TINT, deep)
      + TRUMPET_GLOW * deep * (0.30 + 0.70 * vOpenness.w) * (0.55 + 0.45 * N.y) * lit;
  }
  if (isBand && !isCylinder) {
    // A card in front of the ring, for its words
    light += tint * RING_CARD * gradedLamp(P, R, vec3(1.95, 0.05, 5.6), vec3(-0.3523, -0.009, -0.9358),
      vec3(0.9359, -0.0034, -0.3523), vec2(1.25, 0.95), blur, vec2(0.25, 1.45), 0.35).x * 1.9 * lit * polish;
  }
  if (id == GOLD && !isCylinder && P.z > 0.36 && dot(P.xy, P.xy) < 0.109) {
    // The gold ring mirrors its surroundings: inside, a dark hollow and the
    // red of the ruby, whose facets show as stripes; outside, the plates
    float r = length(P.xy), inside = 1.0 - smoothstep(0.2345, 0.2545, r), outside = smoothstep(0.314, 0.329, r);
    float up = 0.5 + 0.5 * dot(P.xy / r, vec2(-0.30, 0.95));
    light *= mix(1.0, mix(0.20, 0.62, up), inside) * mix(1.0, 0.60, outside);
    float a = atan(P.y, P.x), stripe = 0.5 + 0.5 * cos(a * 8.0 + 26.0 * R.x - 19.0 * R.y);
    float facets = 0.30 + 0.90 * stripe * stripe + 0.35 * (0.5 + 0.5 * cos(a * 24.0 - 31.0 * R.x));
    light += tint * RUBY_IN_GOLD * inside * facets * (0.16 + 0.85 * sqrt(uFire)) * mix(1.0, 0.45, up)
      * mix(0.25, 1.0, rim);
  }
  if (id == ARMOR || part != BANK) {
    // A lamp behind, at the right, whose height follows the part: it draws
    // the edges, the more the flatter one looks along them.
    vec3 K = vec3(3.9, clamp(P.y + 0.6, -2.0, 3.4), -3.3) - P, L = normalize(K), H = normalize(L + V);
    vec2 rough = vec2(min(alpha + 0.55 * turn, 0.5) + 0.02, 0.035 + 0.55 * turn), rough2 = rough * rough;
    float nh = max(dot(N, H), 0.0), nl = clamp(dot(N, L) * 1.3 + 0.10, 0.0, 1.0);
    float fresnel = pow(1.0 - clamp(dot(V, H), 0.0, 1.0), 5.0);
    vec2 d = nh * nh * (rough2 - 1.0) + 1.0;
    vec2 shine = min(rough2 / (d * d) * (23.4 / dot(K, K)) * nl
      / (4.0 * max(nv, 0.12) * max(nl, 0.25) + 0.05), vec2(6.0, 9.0));
    // On the wheel and the frame it is weaker, or they would get a white outline.
    float share = id == ARMOR ? mix(0.10, 1.0, smoothstep(0.02, 0.14, turn))
      : part == WHEEL ? (uDim > 1.0 ? 0.05 : 0.42) : id == FRAME ? 0.40 : 1.0;
    light += ((tint + (1.0 - tint) * fresnel) * shine.x * air + (0.05 + 0.95 * fresnel) * coat.x * shine.y * 0.5)
      * share * RIM * rim * vOpenness.w * polish;
    // The edges of what stands behind are wider: they would be out of focus.
    if (isBehind && uDim <= 1.0) {
      light += RIM * rim * vOpenness.w * (part == WHEEL
        ? 0.13 * smoothstep(0.98, 0.80, N.z) * smoothstep(0.10, 0.70, dot(N.xy, vec2(0.98, 0.20)))
          * step(1.0, length(P.xy))
        : 0.75 * smoothstep(0.62, 0.99, 1.0 - nv) * smoothstep(0.1, 0.8, dot(N, vec3(0.96, 0.1, -0.26))));
    }
  }
  // Between the fins, metal lights metal: it is never quite black there.
  if (part == BANK && (id == FRAME || id == SILVER)) {
    light += FIN_GLOW * (1.0 - near) * lit * (0.35 + 0.65 * vOpenness.w)
      * (1.0 - 0.6 * smoothstep(0.5, 1.0, vBrightness));
  }

  // What the lights of the machine do to the faces near them: the ruby, the
  // red light below it, and the requests in the intakes
  vec3 answer = tint * 0.9 + 0.035 * coat.x;
  if (uFire > 0.0) {
    vec3 L = vec3(0.0, 0.0, 0.40) - P;
    float d2 = dot(L, L);
    L *= inversesqrt(d2);
    light += answer * RUBY_LIGHT * uFire
      * (0.35 * max(0.35 + 0.65 * dot(N, L), 0.0) + 1.4 * pow(max(dot(R, L), 0.0), 7.0))
      * 0.045 / (d2 + 0.020)
      * mix(smoothstep(0.27, 0.33, P.z), 1.0, uOpen);  // closed petals keep it from the gear below the ring
  }
  if (uBeam > 0.0) {
    float end = mix(OUTLET.y, FLOOR, clamp(uBeam * 2.0, 0.0, 1.0));
    vec3 L = vec3(OUTLET.x, clamp(P.y, end, OUTLET.y), OUTLET.z) - P;
    float d = length(L);
    L /= d;
    light += answer * RUBY_LIGHT * uPulse * min(1.0, uBeam * 2.0)
      * (0.45 * max(0.3 + 0.7 * dot(N, L), 0.0) + 1.1 * pow(max(dot(R, L), 0.0), 5.0))
      * 0.040 / (d + 0.03) * exp(-d * 1.6) * openness;
  }
  if (isCylinder) {
    vec4 request = uRequests[vKind.y];
    if (request.w > 0.0) {
      vec3 L = request.xyz - P;
      float d2 = dot(L, L);
      L *= inversesqrt(d2);
      light += (tint * 0.9 + 0.06 * coat.x) * REQUEST_LIGHT * 1.10 * request.w
        * (0.45 * max(0.35 + 0.65 * dot(N, L), 0.0) + 1.3 * pow(max(dot(R, L), 0.0), 5.0))
        * 0.060 / (d2 + 0.012);
    }
  }

  if (uMirror > 0.5 || uDim > 0.0) {
    // These pictures are made smaller, so that one broken number would
    // spread, and a glint on a tooth would become a bright disk.
    pixel = vec4(mix(vec3(0.0), min(light, uDim > 1.0 ? 0.5 : uDim > 0.0 ? 4.0 : 1.6), lessThan(abs(light), vec3(1e4)))
      * (uDim > 0.0 ? uDim : 1.0), 1.0);
    return;
  }
  pixel = vec4(tone(light * uExposure * vignette(gl_FragCoord.xy)) + grain(gl_FragCoord.xy) * 0.010, 1.0);
}`;

const RUBY_VERTEX = PLACES + /* glsl */`
layout(location = 0) in vec3 position;
layout(location = 1) in vec3 normal;
uniform mat4 uView;
uniform vec4 uRuby;  // the center of the stone, and its radius
uniform vec3 uMove;
uniform float uMirror;
out vec3 vPoint, vOwn;
flat out vec3 vNormal;
void main() {
  vPoint = position + uRuby.xyz;
  vOwn = position / uRuby.w;
  vNormal = normal;
  vec3 world = vPoint;
  if (uMirror > 0.5) world.y = 2.0 * FLOOR - world.y;
  world += uMove;
  gl_Position = uView * vec4(world, 1.0);
}`;
const RUBY_FRAGMENT = STUDIO + LIGHTS + RUBY + /* glsl */`
in vec3 vPoint, vOwn;
flat in vec3 vNormal;
uniform float uLoad, uMirror;
out vec4 pixel;
void main() {
  float lit = smoothstep(0.0, 0.09, uLoad * 1.34 - 0.17 - 0.5);
  vec3 light = ruby(vOwn, normalize(vPoint - uEye), normalize(vNormal), vPoint, uFire, lit);
  if (uMirror > 0.5 || uDim > 0.0) {
    pixel = vec4(mix(vec3(0.0), min(light, uDim > 0.0 ? 4.0 : 1.6), lessThan(abs(light), vec3(1e4)))
      * (uDim > 0.0 ? uDim : 1.0), 1.0);
    return;
  }
  pixel = vec4(tone(light * vignette(gl_FragCoord.xy)) + grain(gl_FragCoord.xy) * 0.010, 1.0);
}`;

// One triangle that covers the picture: the wall and the floor, wherever
// nothing stands in front of them
const ROOM_VERTEX = /* glsl */`
layout(location = 0) in float corner;
out vec2 vScreen;
void main() {
  vec2 p = vec2(corner == 1.0 ? 3.0 : -1.0, corner == 2.0 ? 3.0 : -1.0);
  vScreen = p;
  gl_Position = vec4(p, 1.0, 1.0);
}`;
const ROOM_FRAGMENT = STUDIO + LIGHTS + /* glsl */`
in vec2 vScreen;
out vec4 pixel;
uniform vec3 uForward, uRight, uUp;     // the camera
uniform vec2 uShift, uLens;             // where it looks on the screen, and how wide
uniform vec2 uWall;                     // the direction in which the wall is
uniform vec3 uBand;                     // the band of light on it: place, width, strength
uniform float uLoad, uExposure;
uniform sampler2D uMirrored;            // the machine as the floor shows it
uniform float uMirrorMost;              // the most light that it gives back
uniform float uMirrorSeen;              // how much of the machine it still shows on the way in
uniform vec3 uFade;                     // the depth from which it fades, to which, and how much
uniform sampler2D uBehind;              // what is out of focus: the second engine, or the wheel and the pipes
uniform vec2 uBehindBlur;               // the radius of the blur, and how much it grows to the right, away from us
uniform float uBehindSeen;
const float EDGE = -4.4;                // the far edge of the floor

float wall(vec2 p) {
  float y = p.y + 1.28, up = max(y, 0.0);
  float b = uBand.z * exp(-y * y / (y > 0.0 ? 0.44 : 0.24)) + 0.020 * exp(-up / 1.5) + 0.0035;
  float x = (p.x - uBand.x) / uBand.y;
  return b * mix(0.15, 1.0, exp(-x * x)) + 0.0012;
}
// The tight shadow around the feet of the stand
float feet(vec2 p) {
  vec2 a = abs(vec2(abs(p.x) - 0.462, p.y + 0.20)) - vec2(0.075, 0.63);
  vec2 b = abs(vec2(p.x, p.y + 0.74)) - vec2(0.40, 0.0425);
  float d = min(length(max(a, 0.0)), length(max(b, 0.0)));
  return (1.0 - 0.80 * exp(-d / 0.028)) * (1.0 - 0.45 * exp(-d / 0.16));
}
void main() {
  vec3 d = normalize(uForward + (vScreen.x - uShift.x) * uLens.x * uRight
    + (vScreen.y - uShift.y) * uLens.y * uUp);
  vec3 ahead = vec3(uWall.x, 0.0, uWall.y), side = vec3(uWall.y, 0.0, -uWall.x);
  float far = (-7.0 - dot(uEye, ahead)) / dot(d, ahead);  // the wall is 7 behind the engine
  vec3 onWall = uEye + d * far;
  onWall.x = dot(onWall, side);
  float room = mix(0.55, 1.0, uLoad);
  vec3 light = ROOM * wall(onWall.xy) * room;
  if (d.y < -1e-4) {
    float t = (FLOOR - uEye.y) / d.y;
    vec3 Q = uEye + d * t;
    float isFloor = smoothstep(EDGE - 0.90, EDGE + 1.10, dot(Q.xz, uWall));
    if (isFloor > 0.0) {
      // A black glossy floor: it mirrors the wall and the machine.
      vec3 r = vec3(d.x, -d.y, d.z), mirrored = Q + r * ((-7.0 - dot(Q, ahead)) / dot(r, ahead));
      mirrored.x = dot(mirrored, side);
      float free = feet(Q.xz), F = 0.039 + 0.961 * pow(1.0 + d.y, 5.0);
      vec3 ground = ROOM * (wall(mirrored.xy) * F * room) * free;
      // The machine, the blurrier and the longer the higher the mirrored point
      // is above the floor
      vec2 at = vScreen * 0.5 + 0.5;
      float y0 = uEye.y + d.y * (-dot(uEye, ahead) / dot(d, ahead)), h = max(FLOOR - y0, 0.0);
      float tall = 0.0008 + 0.010 * h, wide = (0.0005 + 0.0022 * h) * uSize.y / uSize.x;
      vec4 a = vec4(0.0);
      if (uMirrorSeen > 0.0) {
        float phase = grain(gl_FragCoord.xy) / 1.6 + 0.5, sum = 0.0;
        float level = max(0.0, log2(max(tall / 9.0, wide) * uSize.y * 0.5));
        for (int i = 0; i < 18; i++) {
          float k = (float(i) + phase) / 9.0 - 1.0, w = exp(-2.2 * k * k);
          a += w * textureLod(uMirrored, at + vec2(sin(float(i) * 2.4 + phase * 6.28) * wide, k * tall), level);
          sum += w;
        }
        a = mix(a / sum, textureLod(uMirrored, at, log2(uSize.y * 0.5 * (0.010 + 0.022 * h))), 0.26) * uMirrorSeen;
      }
      vec3 machine = a.rgb * uExposure * F * mix(0.55, 1.0, free);
      // In a tall picture the title stands on the floor, so the mirrored
      // machine has a limit there and fades towards the lower edge.
      ground = ground * (1.0 - a.a) + uMirrorMost * (1.0 - exp(-machine / uMirrorMost));
      ground = (ground + 0.0019) * (1.0 - uFade.z * smoothstep(uFade.x, uFade.y, h));
      // Dust
      ground += (random2(floor(Q.xz * 190.0)) > 0.9975 ? 0.006 : 0.0)
        * (1.0 - uFade.z * smoothstep(uFade.x, uFade.y, h));
      // Where the red light meets the floor
      vec2 e = Q.xz - OUTLET.xz;
      float e2 = dot(e, e), arrived = smoothstep(0.40, 0.55, uBeam);
      ground += RUBY_LIGHT * uPulse * arrived
        * (0.85 * exp(-e2 / 0.0007) + 0.055 / (1.0 + e2 * 38.0) * exp(-e2 * 0.8));
      light = mix(light, ground, isFloor);
    }
  }
  vec2 at = vScreen * 0.5 + 0.5;
  // Where a small copy of the picture has nothing, there is nothing to blur.
  if (uBehindBlur.x > 0.0 && textureLod(uBehind, at, 4.0).a > 0.0) {
    // Out of focus, every point is a disk.
    vec4 a = vec4(0.0);
    float radius = uBehindBlur.x * max(0.15, 1.0 + uBehindBlur.y * (vScreen.x - uShift.x) * uLens.x);
    float level = max(0.0, log2(radius * uSize.y * 0.25) + 0.5);
    for (int i = 0; i < 24; i++) {
      float r = sqrt((float(i) + 0.5) / 24.0), w = float(i) * 2.39996;
      a += textureLod(uBehind, at + vec2(cos(w) * uSize.y / uSize.x, sin(w)) * r * radius, level);
    }
    a /= 24.0;
    light = light * (1.0 - a.a * uBehindSeen) + a.rgb;
  }
  pixel = vec4(tone(light * vignette(gl_FragCoord.xy)) + grain(gl_FragCoord.xy) * 0.012, 1.0);
}`;

// A line of light between two points, as a strip of two triangles that faces
// the eye and has round ends. vLine is the place on it in pixels: along,
// across, and its half width.
const LINE_VERTEX = /* glsl */`
layout(location = 0) in float corner;
uniform vec3 uFrom, uTo;
uniform float uWidth, uFocal;  // half of the width, and the pixels of a unit at the distance 1
uniform mat4 uView;
uniform vec2 uSize;
out vec3 vLine;
out float vLength;
void main() {
  int i = int(corner);
  float side = float(i & 1) * 2.0 - 1.0, end = float(i >> 1);
  vec4 a = uView * vec4(uFrom, 1.0), b = uView * vec4(uTo, 1.0);
  vec2 along = (b.xy / b.w - a.xy / a.w) * uSize * 0.5;
  vLength = length(along);
  along = vLength > 1e-3 ? along / vLength : vec2(0.0, 1.0);
  vec4 p = mix(a, b, end);
  float w = uWidth * uFocal / p.w;
  vLine = vec3(mix(-w, vLength + w, end), side * w, w);
  p.xy += (vec2(-along.y, along.x) * side + along * (end * 2.0 - 1.0)) * w / uSize * 2.0 * p.w;
  gl_Position = p;
}`;
const LINE_FRAGMENT = /* glsl */`
in vec3 vLine;
in float vLength;
uniform vec3 uMiddle, uGlow;  // the colors
uniform vec4 uProfile;        // how thin the middle is, the strength of the glow, the brightness at both ends
out vec4 pixel;
void main() {
  float along = clamp(vLine.x / max(vLength, 1.0), 0.0, 1.0);
  float d = length(vec2(vLine.y, max(0.0, max(-vLine.x, vLine.x - vLength)))) / vLine.z;
  float strength = mix(uProfile.z, uProfile.w, along);
  float middle = exp(-d * d * uProfile.x), glow = pow(max(0.0, 1.0 - d), 2.6) * uProfile.y;
  pixel = vec4((uMiddle * middle + uGlow * glow) * strength, 1.0);
}`;

// ---- Baking (bake.js): how much of the sky and of the lamps each vertex sees ----

const DEPTH_VERTEX = INPUT + /* glsl */`
uniform mat4 uView;
void main() {
  gl_Position = uView * partMatrix(int(kind.z + 0.5) + gl_InstanceID * uStride) * vec4(position, 1.0);
}`;
const DEPTH_FRAGMENT = /* glsl */`void main() {}`;
// Each vertex is one point of the tables. It asks the picture of depths, drawn
// from the lamp, whether something stands between them.
const SIGHT_VERTEX = INPUT + /* glsl */`
uniform mat4 uView;
uniform sampler2D uDepth;
uniform vec3 uFrom;        // the lamp, or the direction of a part of the sky
uniform vec4 uWeight;
uniform float uIsLamp;
uniform vec2 uTableSize;
uniform int uRow;          // where the table for these petals starts
out vec4 vOpenness, vReach;
void main() {
  mat4 M = partMatrix(int(kind.z + 0.5) + gl_InstanceID * uStride);
  vec3 world = (M * vec4(position, 1.0)).xyz, N = normalize(mat3(M) * normal);
  vec3 D = uIsLamp > 0.5 ? normalize(uFrom - world) : uFrom;
  vec4 c = uView * vec4(world + N * 0.007, 1.0);
  vec3 s = c.xyz / c.w * 0.5 + 0.5;
  float seen = 0.0;
  if (any(lessThan(s.xy, vec2(0.002))) || any(greaterThan(s.xy, vec2(0.998)))) seen = 1.0;
  else for (int k = 0; k < 4; k++) {
    seen += step(s.z - 0.0016, textureLod(uDepth, s.xy + (vec2(k & 1, k >> 1) - 0.5) / 1024.0, 0.0).r) * 0.25;
  }
  float nd = dot(N, D);
  vOpenness = uIsLamp > 0.5 ? vec4(0.0) : vec4(D * seen * max(nd, 0.0), seen * max(nd, 0.0)) * uWeight.x;
  vReach = uIsLamp > 0.5 ? uWeight * seen * smoothstep(-0.12, 0.10, nd) : vec4(0.0);
  int id = uFirst + gl_InstanceID * uVertices + gl_VertexID;
  gl_Position = vec4((vec2(id % ${TABLE}, id / ${TABLE} + uRow) + 0.5) / uTableSize * 2.0 - 1.0, 0.0, 1.0);
  gl_PointSize = 1.0;
}`;
const SIGHT_FRAGMENT = /* glsl */`
in vec4 vOpenness, vReach;
layout(location = 0) out vec4 openness;
layout(location = 1) out vec4 reach;
void main() {
  openness = vOpenness;
  reach = vReach;
}`;

/** The vertex and the fragment shader of each program */
export const SHADERS = {
  machine: [MACHINE_VERTEX, MACHINE_FRAGMENT],
  ruby: [RUBY_VERTEX, RUBY_FRAGMENT],
  room: [ROOM_VERTEX, ROOM_FRAGMENT],
  line: [LINE_VERTEX, LINE_FRAGMENT],
  depth: [DEPTH_VERTEX, DEPTH_FRAGMENT],
  sight: [SIGHT_VERTEX, SIGHT_FRAGMENT],
};

// The shaders of the inside of the engine. stage.js draws with them and sets
// the names that start with u; those that start with v go from the vertices to
// the pixels between them.
//
// P is a point of the set (places.js) and S the same point in the studio,
// whose light and coordinates are those of the engine. N is its normal, V the
// direction to the eye, R that of the mirrored eye, and L that of a light.
import { INSIDE_NAMES, MATERIALS } from '../engine/paint.js';
import { RUBY as STONE } from '../engine/ruby.js';
import { PAINTED, STUDIO } from '../engine/studio.js';
import { RUBY } from './camera.js';
import { HINGE_Z, PART, STUDIO as TO_STUDIO, SURFACE } from './places.js';

/** The width of the tables that hold two numbers of light for each vertex */
export const TABLE = 1024;
/** The most lights that one picture has */
export const LIGHTS = 10;
/** What a quad shows. A word from the sheet has its place there instead, which is never negative. */
export const QUAD = { request: -1, label: -2, haze: -3, tail: -4, look: -5, row: -6, line: -7 };

const PLACES = /* glsl */`
const int FLAPS = ${PART.flap}, WHEELS = ${PART.wheel};
const int TURNED = ${SURFACE.turned}, DIAL = ${SURFACE.dial}, GROOVE = ${SURFACE.groove}, LATE = ${SURFACE.late};
`;

// ---- The solid set ----

// The vertices of the set and of what is behind it: position and normal, the
// place on the sheet of words (sheet.js), and material, brightness, part and
// surface.
const INPUT = PLACES + /* glsl */`
layout(location = 0) in vec3 position;
layout(location = 1) in vec3 normal;
layout(location = 2) in vec2 place;
layout(location = 3) in vec4 kind;
uniform mat4 uView;
uniform int uFirst;  // the number of the first vertex in the tables of light
`;
const SOLID_VERTEX = INPUT + /* glsl */`
uniform mat4 uParts[${PART.count}];
uniform sampler2D uOpenness, uReach;  // of each vertex (bake.js)
uniform float uFallen;                // how far a flap is down
out vec3 vPoint, vOwn;                // where it is, and where it was before its part moved
centroid out vec3 vNormal;
out vec2 vPlace;
out float vBrightness;
centroid out vec4 vOpenness, vReach;
flat out ivec2 vKind;                 // material, surface
void main() {
  int part = int(kind.z + 0.5), id = uFirst + gl_VertexID;
  ivec2 at = ivec2(id % ${TABLE}, id / ${TABLE});
  mat4 M = uParts[part];
  vec4 world = M * vec4(position, 1.0);
  vPoint = world.xyz;
  vOwn = position;
  vNormal = mat3(M) * normal;
  vPlace = place;
  vBrightness = kind.y;
  vKind = ivec2(int(kind.x + 0.5), int(kind.w + 0.5));
  vOpenness = texelFetch(uOpenness, at, 0);
  vReach = texelFetch(uReach, at, 0);
  // Nothing is baked for the flaps, which come out of the shade as they fall.
  if (part >= FLAPS && part < WHEELS) {
    vOpenness = vec4(normalize(vNormal), 1.0) * mix(0.55, 1.0, uFallen);
    vReach = vec4(mix(0.42, 1.0, uFallen));
  }
  gl_Position = uView * world;
  // On its way down a flap would cut into the copper ring, so it is drawn in front of everything there.
  if (part >= FLAPS && part < WHEELS) gl_Position.z -= 0.012 * gl_Position.w;
}`;

// What all pixels of the set share: where they are in the studio, and the
// lights and shadows that move
const SCENE = /* glsl */`
const float SCALE = ${TO_STUDIO.scale};
const vec3 CENTER = vec3(0.0, 0.0, ${TO_STUDIO.z});
uniform vec3 uEye;
uniform vec2 uSize;                 // of the picture, in pixels
uniform float uFire;                // the light in the ruby
uniform sampler2D uHeights;         // how high the set is, seen from the front
uniform vec4 uHeightsAt;            // the lower left corner of that map, and its size
uniform int uLights;                // how many there are of the following
uniform vec4 uLightFrom[${LIGHTS}], uLightTo[${LIGHTS}];  // a line of light: its two ends, and how strong it is there
uniform vec3 uLightColor[${LIGHTS}];
uniform vec4 uFlap;                 // the flap that is down: its hinge, half of its width (0: none is), its height
uniform vec2 uFlapTurn;             // the cosine and the sine of its angle

float heightAt(vec2 p, float level) { return textureLod(uHeights, (p - uHeightsAt.xy) / uHeightsAt.zw, level).r; }

// How much of the light from L reaches P past the other parts, 0 to 1: a walk
// over the map of heights, in steps that get longer. The first one is stride
// long, and the light comes from a cone that opens by wide per unit.
float freeWay(vec3 P, vec3 N, vec3 L, int steps, float stride, float wide) {
  float hidden = 0.0, offset = random2(gl_FragCoord.xy) - 0.5;
  for (int i = 0; i < steps; i++) {
    float t = stride * (float(i) + 0.85 + 0.7 * offset) * (1.0 + 0.22 * float(i));
    vec3 q = P + N * 0.006 + L * t;
    hidden = max(hidden, (heightAt(q.xy, 0.9 + 0.38 * float(i)) - q.z) / (0.004 + t * wide));
  }
  return 1.0 - clamp(hidden, 0.0, 1.0);
}

// The same past the flap that is down, whose shadow gets softer by wide per unit
float pastFlap(vec3 P, vec3 L, float wide) {
  if (uFlap.z <= 0.0) return 1.0;
  vec3 hinge = vec3(uFlap.xy, ${HINGE_Z.toFixed(3)}) - P;
  vec3 facing = vec3(0.0, -uFlapTurn.y, uFlapTurn.x), down = vec3(0.0, -uFlapTurn.x, -uFlapTurn.y);
  float t = dot(hinge, facing) / dot(L, facing);
  if (t <= 0.004) return 1.0;
  vec3 q = L * t - hinge;
  float soft = 0.004 + wide * t;
  vec2 inside = 1.0 - smoothstep(vec2(-soft), vec2(soft),
    vec2(abs(q.x) - uFlap.z, abs(dot(q, down) - uFlap.w * 0.5) - uFlap.w * 0.5));
  return 1.0 - inside.x * inside.y;
}

// The light of the requests, the signs and the gauge at P: what a surface
// scatters, and what it mirrors (the higher the power, the sharper)
void nearLights(vec3 P, vec3 N, vec3 V, float power, out vec3 scattered, out vec3 mirrored) {
  scattered = mirrored = vec3(0.0);
  for (int i = 0; i < uLights; i++) {
    vec3 from = uLightFrom[i].xyz, line = uLightTo[i].xyz - from;
    float along = clamp(dot(P - from, line) / max(dot(line, line), 1e-6), 0.0, 1.0);
    vec3 toLight = from + line * along - P;
    float d2 = dot(toLight, toLight), near = max(0.0, 1.0 - d2 / 0.30);  // it ends at 0.55
    if (near <= 0.0) continue;
    vec3 L = toLight * inversesqrt(d2 + 1e-6);
    float strength = mix(uLightFrom[i].w, uLightTo[i].w, along) * near * near / (0.35 + d2 * 60.0);
    scattered += uLightColor[i] * strength * clamp(dot(N, L) * 0.9 + 0.1, 0.0, 1.0);
    mirrored += uLightColor[i] * strength * pow(max(dot(N, normalize(L + V)), 0.0), power);
  }
}
`;

// The set is drawn with three programs of this one text. PANELS is for the
// painted panels alone, which fill most of the picture: they mirror the parts
// around them, and need nothing of the other materials. BEHIND is for what is
// out of focus: without the grains of the paint, and without the near lights.
const SOLID_FRAGMENT = STUDIO + PAINTED + INSIDE_NAMES + PLACES + SCENE + /* glsl */`
in vec3 vPoint, vOwn;
centroid in vec3 vNormal;
in vec2 vPlace;
in float vBrightness;
centroid in vec4 vOpenness, vReach;
flat in ivec2 vKind;
uniform vec4 uColor[${MATERIALS}], uCoat[${MATERIALS}];  // the paints (engine/paint.js, insidePalette)
uniform sampler2D uSheet;                                // the words
uniform float uExposure;
uniform float uDeep;                                     // the brightness of what is far back
uniform float uDial;                                     // the light of the gauge
uniform float uLate;                                     // that of what stays in the dark until the third scene
out vec4 pixel;

void main() {
  vec3 P = vPoint, V = normalize(uEye - P), N = normalize(vNormal);
#ifdef PANELS
  const int id = ARMOR;
#else
  int id = vKind.x;
#endif
  float nv = dot(N, V);
  if (nv < 0.02) N = normalize(N + V * (0.02 - nv));  // no normal looks away from the eye
  nv = clamp(dot(N, V), 0.0, 1.0);
  vec3 nx = dFdx(N), ny = dFdy(N), S = P * SCALE + CENTER;
  float size = length(dFdx(P)) + length(dFdy(P));

  vec4 ink = vPlace.x >= 0.0 ? texture(uSheet, vPlace) : vec4(0.0), color = uColor[id], coat = uCoat[id];
  // Below 0, the brightness of a vertex goes on into the dark: -2 is the deepest shade.
  float shaded = clamp(-0.5 * vBrightness, 0.0, 1.0);
  float air = vBrightness < 0.0 ? mix(0.34, 0.07, shaded) : mix(0.34, 1.0, smoothstep(0.0, 1.0, vBrightness));
  float openness = clamp(vOpenness.w, 0.0, 1.0);
  // How much of the lamps above, at the left, at the right and in front arrives
  vec4 reach = vec4(clamp(vReach.xy, 0.0, 1.0), openness, clamp(vReach.w, 0.0, 1.0));
  if (uFlap.z > 0.0) {
    openness *= mix(0.35, 1.0, pastFlap(P, vec3(0.05, 0.35, 0.93), 0.55));
    reach *= vec4(
      pastFlap(P, vec3(0.05, 0.90, 0.43), 0.20), pastFlap(P, vec3(-0.895, 0.199, 0.398), 0.20), 1.0,
      pastFlap(P, vec3(0.06, 0.62, 0.78), 0.20)
    );
  }

  // The clear coat is never quite flat.
  vec3 R = N;
  if (coat.x > 0.5) {
    R = normalize(N + 0.0024 * coat.x
      * sin(vOwn.yzx * vec3(35.3, 30.8, 42.2) + 2.0 * sin(vOwn.zxy * vec3(14.8, 19.4, 12.5))));
  }
  R = reflect(-V, R);
  float turn = min(0.80 * sqrt(dot(nx, nx) + dot(ny, ny)), 0.6);  // how much the normal turns within a pixel
  float alpha = color.w * color.w, F = 0.050 + 0.950 * pow(1.0 - nv, 5.0);
  float open = cone(R, vOpenness, 0.30);                          // how free the way along R is
  bool isRing = id == GOLD && length(S.xy) < 0.332 && S.z > 0.36, isBand = isRing && vPlace.x >= 0.0;
  if (isRing) open = 1.0;
  vec3 ground, gloss;
  studio(S, R, vec2(1.35 * alpha + turn + (isBand ? 0.10 : 0.0), 0.012 + turn), reach, vec2(1.0), 1.0, 1.0,
    ground, gloss);

  // A lamp behind, at the right, whose height follows the part: it draws the edges.
  vec3 K = vec3(3.9, clamp(S.y + 0.6, -2.0, 3.4), -3.3) - S, L = normalize(K), H = normalize(L + V);
  vec2 rough = vec2(min(alpha + 0.55 * turn, 0.5) + 0.02, 0.035 + 0.55 * turn), rough2 = rough * rough;
  float nh = max(dot(N, H), 0.0), nl = clamp(dot(N, L) * 1.3 + 0.10, 0.0, 1.0);
  float fresnel = pow(1.0 - clamp(dot(V, H), 0.0, 1.0), 5.0);
  vec2 d = nh * nh * (rough2 - 1.0) + 1.0;
  vec2 shine = min(rough2 / (d * d) * (23.4 / dot(K, K)) * nl
    / (4.0 * max(nv, 0.12) * max(nl, 0.25) + 0.05), vec2(6.0, 9.0));

#ifdef PANELS
  // A panel mirrors what stands around it, where it would show light: the way along R is walked.
  open = mix(0.4, 1.0, smoothstep(-0.15, 0.10, R.z));
  if (R.z > -0.05 && vBrightness > -1.0 && gloss.g * F + ground.g * 0.10 + shine.y * 0.04 > 0.010) {
    open *= mix(1.0, freeWay(P, N, R, 8, 0.022, 1.30), smoothstep(-0.05, 0.10, R.z));
  }
#endif
  ground *= mix(0.05, 1.0, smoothstep(0.10, 0.75, openness) * mix(0.35, 1.0, open));
  gloss *= mix(0.02, 1.0, smoothstep(0.20, 0.80, openness) * open);
  float late = uLate;
#ifdef PANELS
  if (vKind.y == LATE) {
    late = mix(0.42, 1.0, uLate);
    gloss *= mix(0.16, 1.0, uLate);
  }
#endif

  // The very wide reflection of the grains of metal
  vec3 toTop = vec3(0.3, 4.3, 0.6) - S, toFront = vec3(0.2, 4.4, 5.6) - S;
  vec3 wide = WARM * (
      14.0 / dot(toTop, toTop) * 0.80 * lobe(R, vec3(0.100, 0.953, 0.286), 2.0) * reach.x
      + 36.0 / dot(toFront, toFront) * 0.78 * lobe(R, vec3(0.028, 0.617, 0.786), 3.5) * reach.w
      + uFill * 0.10 * lobe(R, vec3(0.05, -0.29, 0.956), 5.0) * openness
    )
    + COOL_HAZE * 0.34 * lobe(R, vec3(-0.895, 0.199, 0.398), 4.0) * reach.y
    + 0.22 * lobe(R, vec3(0.977, 0.206, -0.05), 4.0) * openness
    + WARM * reach.w * 2.4 * lobe(R, normalize(vec3(0.4, 4.15, 3.1) - S), 11.0) * openness
    + 0.022 * openness;
#ifndef PANELS
  if (vKind.y == TURNED) {
    // The circles of the lathe spread the light along them, into two bright
    // sectors. They start at the axis of the ruby, on the other gears as well.
    vec2 outwards = normalize(vOwn.xy + 1e-5);
    float around = atan(outwards.y, outwards.x), sector;
    // A cosine can come out a little below -1, and a power of what is below 0 is no number.
    sector = pow(max(0.5 + 0.5 * cos(2.0 * (around - 2.02)), 0.0), 2.2);
    ground *= 0.5 + 1.6 * sector;
    wide *= 0.6 + 1.2 * sector;
  }
#endif
  float glow = 0.0;
#ifndef PANELS
  if (vKind.y == DIAL) {
    glow = max(0.0, uDial - 0.55) * 0.55;
    ink.rgb *= min(uDial, 1.0) * 1.15;
    if (vPlace.x < 0.0) {  // the hand
      color.rgb *= min(uDial, 1.0) * 1.2;
      ink = vec4(0.0);
    }
  }
#endif

  // The layers of the paint: the ground through the color, the ink, and the
  // clear coat with its sharp reflection
  float path = 1.0 / sqrt(1.0 - (1.0 - nv * nv) / 2.56), polish = 1.0 - (id == GOLD ? 0.97 * ink.a : 0.0);
  vec3 tint = pow(color.rgb, vec3(1.0 + (path - 1.0) * coat.w));
  if (id == GOLD || id == ACCENT) ink.rgb *= 0.03;  // there, words are engraved and filled
#ifdef PANELS
  // Ink on a panel scatters what falls on it, from wherever one looks.
  vec3 onInk = 0.22 * ground + 0.25 * wide + WARM * (
      36.0 / dot(toFront, toFront) * 0.95 * max(dot(N, normalize(toFront)), 0.0) * reach.w
      + 14.0 / dot(toTop, toTop) * 0.45 * max(dot(N, normalize(toTop)), 0.0) * reach.x
    ) + 0.03 * openness;
#else
  vec3 onInk = 0.30 * ground + 1.05 * wide;
#endif
  vec3 light = tint * (ground + wide * coat.y * (isBand ? 0.72 : 1.0)) * air;
#ifndef PANELS
  if (id == ENAMEL) {
    // White enamel has nearly the same brightness from everywhere.
    light = tint * WARM * (
      36.0 / dot(toFront, toFront) * max(dot(N, normalize(toFront)), 0.0) * reach.w
      + 14.0 / dot(toTop, toTop) * 0.35 * max(dot(N, normalize(toTop)), 0.0) * reach.x + 0.05 * openness
    ) * 1.15;
  }
#endif
#ifndef BEHIND
  if (coat.z > 0.0) light *= 1.0 + 0.30 * grains(vOwn, size) * coat.z;
#endif
  light = (light * (1.0 - ink.a) + ink.rgb * onInk * 0.80) * (1.0 - F * coat.x) * (1.0 - F * coat.x)
    + gloss * F * coat.x * polish * mix(0.30, 1.0, air) * (1.0 - 0.86 * shaded) / (1.0 + 1.6 * turn);
  if (id == COPPER || id == GOLD || id == SILVER) light += tint * gloss * 0.07 * polish;
#ifndef PANELS
  if (glow > 0.0) light += (vPlace.x < 0.0 ? HAND : ink.rgb) * glow;
  if (isRing) {
    // The gold ring mirrors its surroundings: inside, a dark hollow and the
    // red of the ruby, whose facets show as stripes; outside, the plates
    float r = length(S.xy), inside = 1.0 - smoothstep(0.2345, 0.2545, r), outside = smoothstep(0.314, 0.329, r);
    float up = 0.5 + 0.5 * dot(S.xy / r, vec2(-0.30, 0.95));
    float a = atan(S.y, S.x), stripe = 0.5 + 0.5 * cos(a * 8.0 + 26.0 * R.x - 19.0 * R.y);
    float facets = 0.30 + 0.90 * stripe * stripe + 0.35 * (0.5 + 0.5 * cos(a * 24.0 - 31.0 * R.x));
    light *= mix(1.0, mix(0.20, 0.62, up), inside) * mix(1.0, 0.60, outside);
    light += tint * RUBY_IN_GOLD * inside * facets * (0.16 + 0.85 * sqrt(uFire)) * mix(1.0, 0.45, up);
  }
#endif
  light += ((tint + (1.0 - tint) * fresnel) * shine.x * air + (0.05 + 0.95 * fresnel) * coat.x * shine.y * 0.5)
    * RIM * openness * open * polish * mix(0.12, 1.0, smoothstep(0.55, 1.0, air));

  // The light of the ruby. Outside its ring it only reaches what is higher than the edge of the ring.
  L = vec3(0.0, 0.0, 0.40) - S;
  float d2 = dot(L, L);
  L *= inversesqrt(d2);
  light += (tint * 0.9 + 0.035 * coat.x) * RUBY_LIGHT * uFire
    * (0.35 * max(0.35 + 0.65 * dot(N, L), 0.0) * mix(0.25, 1.0, smoothstep(0.30, 0.27, length(P.xy)))
      + 1.4 * pow(max(dot(R, L), 0.0), 7.0))
    * 0.045 / (d2 + 0.020) * max(smoothstep(0.30, 0.285, length(P.xy)), smoothstep(0.100, 0.190, P.z));
#ifndef BEHIND
  bool isMetal = id == GOLD || id == FRAME || id == COPPER || id == SILVER || id == PIPE;
  vec3 scattered, mirrored;
  nearLights(P, N, V, isMetal ? 40.0 : 90.0, scattered, mirrored);
  // The black plates behind the words stay black.
  light += (isMetal
    ? tint * (mirrored * 5.0 + scattered * 1.6)
    : (mirrored * 1.1 * coat.x + scattered * (tint * 3.2 + 0.012)) * (id == BLACK ? 0.22 : 1.0)
  ) * mix(0.35, 1.0, openness);
#endif

  if (vKind.y >= LATE) light *= late;
  light *= mix(uDeep, 1.0, smoothstep(-0.80, -0.05, P.z));
  vec2 q = gl_FragCoord.xy / uSize - 0.5;  // the corners of the picture are a little darker
  pixel = vec4(tone(light * uExposure * (1.0 - 0.55 * dot(q, q))) + grain(gl_FragCoord.xy) * 0.010, 1.0);
}`;

// ---- The ruby ----

const RUBY_VERTEX = /* glsl */`
layout(location = 0) in vec3 position;
layout(location = 1) in vec3 normal;
uniform mat4 uView;
out vec3 vPoint, vOwn;
flat out vec3 vNormal;
void main() {
  vPoint = position + vec3(0.0, 0.0, ${RUBY.z.toFixed(3)});
  vOwn = position;
  vNormal = normal;
  gl_Position = uView * vec4(vPoint, 1.0);
}`;
const RUBY_FRAGMENT = STUDIO + STONE + SCENE + /* glsl */`
in vec3 vPoint, vOwn;
flat in vec3 vNormal;
out vec4 pixel;
void main() {
  vec3 own = vOwn / ${RUBY.scale.toFixed(3)};
  vec3 light = ruby(own, normalize(vPoint - uEye), normalize(vNormal), vPoint * SCALE + CENTER, uFire,
    mix(0.56, 1.08, smoothstep(0.05, 0.85, uFire))) * (1.0 + 0.45 * max(0.0, uFire - 0.85));
  vec2 q = gl_FragCoord.xy / uSize - 0.5;
  pixel = vec4(tone(light * (1.0 - 0.55 * dot(q, q))) + grain(gl_FragCoord.xy) * 0.010, 1.0);
}`;

// ---- Glass: the tubes, and the dome over the dial ----

const GLASS_VERTEX = /* glsl */`
layout(location = 0) in vec3 position;
layout(location = 1) in vec3 normal;
layout(location = 3) in vec4 kind;
uniform mat4 uView;
out vec3 vPoint, vNormal;
out float vIsTube;  // 1, or 0 for the dome
void main() {
  vPoint = position;
  vNormal = normal;
  vIsTube = kind.y;
  gl_Position = uView * vec4(position, 1.0);
}`;
const GLASS_FRAGMENT = STUDIO + SCENE + /* glsl */`
in vec3 vPoint, vNormal;
in float vIsTube;
out vec4 pixel;
void main() {
  vec3 N = normalize(vNormal), V = normalize(uEye - vPoint), S = vPoint * SCALE + CENTER;
  float nv = clamp(dot(N, V), 0.0, 1.0);
  if (!gl_FrontFacing && dot(N, V) < 0.0) discard;
  vec3 R = reflect(-V, N), ground, gloss;
  vec4 reach = vec4(1.0);
  float F = 0.045 + 0.955 * pow(1.0 - nv, 4.2);
  studio(S, R, vec2(0.03, 0.010), reach, vec2(1.0), 1.0, 1.0, ground, gloss);
  // The lights in the tube shine on its front and, from inside, on its back.
  vec3 scattered, mirrored;
  nearLights(vPoint, N, V, 60.0, scattered, mirrored);
  vec3 scatteredBack, mirroredBack;
  nearLights(vPoint, -N, V, 30.0, scatteredBack, mirroredBack);
  float edge = smoothstep(0.46, 0.10, nv);
  vec3 light = gloss * F * mix(0.30, 0.44, vIsTube) + mirrored * 0.55 + mirroredBack * 0.30
    + (scattered + scatteredBack) * (0.012 + 0.10 * edge);
  float opacity = mix(0.03, 0.62, edge * edge) * mix(0.4, 1.0, vIsTube) + 0.04;
  pixel = vec4(pow(clamp(light / (1.0 + 0.55 * light), 0.0, 1.0), vec3(1.0 / 2.2)), 0.0);
  pixel.a = clamp(opacity + 0.6 * max(pixel.r, max(pixel.g, pixel.b)), 0.0, 0.96);
}`;

// ---- Quads: requests and their light, the words, and other flat things. The
// colors are multiplied by the opacity; an opacity of 0 only adds light. ----

const QUAD_VERTEX = /* glsl */`
layout(location = 0) in vec3 position;
layout(location = 1) in vec2 corner;  // -1 to 1, or the place on the sheet of a word
layout(location = 2) in vec4 color;
layout(location = 3) in vec4 kind;    // one of QUAD first, or the cell of a word
layout(location = 4) in vec4 more;
uniform mat4 uView;
out vec2 vCorner;
out vec4 vColor, vMore;
flat out vec4 vKind;
void main() {
  vCorner = corner;
  vColor = color;
  vKind = kind;
  vMore = more;
  gl_Position = uView * vec4(position, 1.0);
}`;
// Half of the way from one kind to the next one: the numbers are not compared exactly.
const after = (kind) => (QUAD[kind] + 0.5).toFixed(1);
const QUAD_FRAGMENT = INSIDE_NAMES + /* glsl */`
in vec2 vCorner;
in vec4 vColor, vMore;
flat in vec4 vKind;
uniform sampler2D uSheet;
out vec4 pixel;
const vec2 SPOT = vec2(-0.34, 0.40);  // where a lamp shows in a ball of dark glass
void main() {
  float r = length(vCorner);
  if (vKind.x < ${after('line')}) {  // the last red line: a bright middle, and a glow around it
    float d = abs(vCorner.y);
    pixel = vec4((mix(vColor.rgb, LINE_MIDDLE, 0.6) * exp(-d * d * 150.0)
      + vColor.rgb * pow(max(0.0, 1.0 - d), 3.0) * 0.30) * smoothstep(1.0, 0.96, vCorner.x), 0.0) * vColor.a;
    return;
  }
  if (vKind.x < ${after('row')}) {  // the light behind a row of the list
    vec2 q = 1.0 - abs(vCorner);
    pixel = vec4(vColor.rgb * smoothstep(0.0, 0.16, q.x) * smoothstep(0.0, 0.6, q.y), 0.0) * vColor.a;
    return;
  }
  if (vKind.x < ${after('look')}) {  // the thin light with which the ruby reads the gauge
    float d = abs(vCorner.y);
    pixel = vec4(vColor.rgb * (exp(-d * d * 60.0) * 1.1 + pow(max(0.0, 1.0 - d), 3.0) * 0.25)
      * smoothstep(-1.0, -0.92, vCorner.x) * smoothstep(1.0, 0.96, vCorner.x), 0.0) * vColor.a;
    return;
  }
  if (vKind.x < ${after('tail')}) {  // the tail of a request, thin at its end
    float t = vCorner.x * 0.5 + 0.5, d = abs(vCorner.y) / mix(0.14, 0.92, t * t);
    pixel = vec4(vColor.rgb * (exp(-d * d * 4.0) * 0.62 + exp(-d * d * 22.0) * 0.55)
      * smoothstep(0.0, 0.62, t), 0.0) * vColor.a;
    return;
  }
  if (vKind.x < ${after('haze')}) {
    float d = max(0.0, 1.0 - r);
    pixel = vec4(vColor.rgb * (pow(d, 3.2) * 0.95 + pow(d, 9.0) * 1.2), 0.0) * vColor.a;
    return;
  }
  if (vKind.x < ${after('label')}) {  // the plate behind a name. vMore: half of its size, and the radius of its corners
    vec2 extent = vMore.xy, q = abs(vCorner * extent) - extent + vMore.z;
    float d = length(max(q, 0.0)) + min(max(q.x, q.y), 0.0) - vMore.z, w = fwidth(d);
    float inside = 1.0 - smoothstep(-w, w, d), frame = inside * smoothstep(-w * 2.6, -w * 1.2, d);
    pixel = vec4(mix(LABEL, vColor.rgb, frame * 0.75) * inside, inside * 0.90) * vColor.a;
    return;
  }
  if (vKind.x < 0.0) {  // a request: a ball that shines if vMore.x is 1, and else one of dark glass
    float w = fwidth(r), inside = 1.0 - smoothstep(1.0 - 1.6 * w, 1.0, r);
    if (inside <= 0.0) discard;
    float z = sqrt(max(0.0, 1.0 - r * r));
    vec3 light = vMore.x > 0.0
      ? mix(vColor.rgb, vec3(1.0), smoothstep(0.30, 0.92, z))
      : vColor.rgb * (0.30 + 0.9 * z) + 0.45 * exp(-dot(vCorner - SPOT, vCorner - SPOT) * 15.0);
    pixel = vec4(pow(clamp(light, 0.0, 1.0), vec3(1.0 / 2.2)) * inside, inside) * vColor.a;
    return;
  }
  // A word, with the haze of its light around it in the color vMore
  vec4 letter = texture(uSheet, vCorner, -0.4);
  float haze = min(1.0, textureLod(uSheet, vCorner, 3.4).a * 0.8 + textureLod(uSheet, vCorner, 4.6).a * 0.9);
  haze = max(0.0, haze - 0.10) * 1.11;
  pixel = vec4(vColor.rgb * letter.r + vMore.rgb * haze * (1.0 - letter.a), letter.a * 0.94) * vColor.a;
}`;

// ---- What is behind, as a picture out of focus: one triangle over everything ----

const BACKDROP_VERTEX = /* glsl */`
layout(location = 0) in float corner;
out vec2 vPlace;
void main() {
  vec2 p = vec2(corner == 1.0 ? 3.0 : -1.0, corner == 2.0 ? 3.0 : -1.0);
  vPlace = p * 0.5 + 0.5;
  gl_Position = vec4(p, 1.0, 1.0);
}`;
const BACKDROP_FRAGMENT = /* glsl */`
in vec2 vPlace;
uniform sampler2D uPicture;
uniform vec2 uBlur;  // the radius of the blur as shares of the width and of the height; 0: as it is
out vec4 pixel;
void main() {
  if (uBlur.x <= 0.0) {
    pixel = vec4(texture(uPicture, vPlace).rgb, 1.0);
    return;
  }
  vec4 sum = vec4(0.0);
  for (int i = 0; i < 16; i++) {
    float a = float(i) * 2.39996, r = sqrt((float(i) + 0.5) / 16.0);
    sum += textureLod(uPicture, vPlace + vec2(cos(a), sin(a)) * r * uBlur, 1.0);
  }
  pixel = sum / 16.0;
}`;

// ---- Baking (bake.js) ----

const DEPTH_VERTEX = INPUT + /* glsl */`
out vec3 vPoint;
flat out int vSurface;
void main() {
  vPoint = position;
  vSurface = int(kind.w + 0.5);
  // The flaps move, so they are left out: their vertices go beside the picture.
  gl_Position = kind.z > ${PART.flap - 0.5} && kind.z < ${PART.wheel - 0.5}
    ? vec4(2.0, 2.0, 2.0, 1.0) : uView * vec4(position, 1.0);
}`;
const DEPTH_FRAGMENT = /* glsl */`void main() {}`;
const HEIGHTS_FRAGMENT = PLACES + /* glsl */`
in vec3 vPoint;
flat in int vSurface;
out vec4 pixel;
void main() {
  if (vSurface >= GROOVE) discard;
  pixel = vec4(vPoint.z, 0.0, 0.0, 1.0);
}`;
// Each vertex is one point of the tables. It asks the picture of depths, drawn
// from the direction uFrom, whether something stands between them.
const SIGHT_VERTEX = INPUT + /* glsl */`
uniform sampler2D uDepth;
uniform vec3 uFrom;
uniform float uSky;    // the share of the sky in this direction
uniform vec4 uLamps;   // the share of each lamp in it: above, left, right (not used), in front
uniform float uRows;   // of the tables
out vec4 vOpenness, vReach;
void main() {
  vec3 N = normalize(normal);
  vec4 c = uView * vec4(position + N * 0.006, 1.0);
  vec3 s = c.xyz * 0.5 + 0.5;
  float seen = 0.0;
  for (int k = 0; k < 4; k++) {
    seen += step(s.z - 0.0012, textureLod(uDepth, s.xy + (vec2(k & 1, k >> 1) - 0.5) / 1024.0, 0.0).r) * 0.25;
  }
  float nd = dot(N, uFrom);
  vOpenness = vec4(uFrom, 1.0) * seen * max(nd, 0.0) * uSky;
  vReach = uLamps * seen * smoothstep(-0.12, 0.10, nd);
  int id = uFirst + gl_VertexID;
  gl_Position = vec4((vec2(id % ${TABLE}, id / ${TABLE}) + 0.5) / vec2(${TABLE}.0, uRows) * 2.0 - 1.0, 0.0, 1.0);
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

const only = (name) => /* glsl */`#define ${name}
` + SOLID_FRAGMENT;
/** The vertex and the fragment shader of each program */
export const SHADERS = {
  panels: [SOLID_VERTEX, only('PANELS')],
  others: [SOLID_VERTEX, SOLID_FRAGMENT],
  behind: [SOLID_VERTEX, only('BEHIND')],
  ruby: [RUBY_VERTEX, RUBY_FRAGMENT],
  glass: [GLASS_VERTEX, GLASS_FRAGMENT],
  quads: [QUAD_VERTEX, QUAD_FRAGMENT],
  backdrop: [BACKDROP_VERTEX, BACKDROP_FRAGMENT],
  depth: [DEPTH_VERTEX, DEPTH_FRAGMENT],
  heights: [DEPTH_VERTEX, HEIGHTS_FRAGMENT],
  sight: [SIGHT_VERTEX, SIGHT_FRAGMENT],
};

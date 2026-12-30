// The canvas of the film. It draws the machine (machine.js) as it stands at the moment, and takes the color of every point
// from the picture before and from the one after, at the place where the point is there. So near and far parts pass each
// other at every frame of the screen as they do in a picture of that very moment, however few pictures there are.
//
// What another part hides in one of the pictures comes from the other one. For that, each picture has a map of how near
// everything is that one sees in it, which is drawn when the picture comes.
//
// The lights that fly are not in the pictures. They are added as light, before the curve that made the pictures from it.
//
// A picture is kept as its light in full and its color in a quarter of the pixels, as the file has it. So it takes 1.5
// bytes a pixel and not 4: a dozen pictures of 3840 x 1920 fit into the memory of a tablet.
import { smooth } from './curve.js';
import { MOST_LIGHTS, ROWS, cameraAt, lightsAt, putParts, seenBy } from './machine.js';

const NEAR = 0.02;   // Nothing is nearer to the camera.
const BEFORE = 0.322; // What is 25 % nearer stands before a point, and is not a part of the same thing: in powers of two.
const ALONG = 64;    // so many places along a light at which one asks whether it is seen
const SHUTTER = 0.4, MOST_BLUR = 0.012, JUMP = 2; // the share of a frame for which a film is open, and the longest way, of the height of the window; who goes farther in one frame jumps
const JOIN = 17.1;   // Here the camera is in another place from one picture to the next: the middle of JOIN in art/film/timeline.py.
const VERTEX = /* glsl */`#version 300 es
in vec2 p; out vec2 uv; uniform highp vec4 uFit;
void main() { uv = (p * vec2(0.5, -0.5) + 0.5) * uFit.xy + uFit.zw; gl_Position = vec4(p, 0.0, 1.0); }`;
// Where a camera sees a point of the room
const VIEW = /* glsl */`vec4 seen(vec3 room, vec4 view[4]) {
  vec4 w = vec4(room, 1.0), lens = view[3]; float far = -dot(view[2], w);
  return vec4((dot(view[0], w) * lens.x - lens.y * far) * 2.0 / uAspect, (dot(view[1], w) * lens.x - lens.z * far) * 2.0, far - 2.0 * ${NEAR.toFixed(2)}, far);
}
`;
// Every point at the moment, and where the two pictures have it
const MACHINE = /* glsl */`#version 300 es
precision highp float; precision highp int; precision highp sampler2D;
in vec3 aPoint; in vec3 aDelta; in uint aPart;
uniform sampler2D uParts; uniform float uAspect, uMost; uniform vec4 uFit; // the table of putParts
uniform vec4 uNow[4], uViewA[4], uViewB[4]; // the rows of a camera, and its lens, its shift and how long the arm is
out vec4 vA, vB; out vec3 vRoom; flat out vec3 vIsThere; // in the first picture, in the second, and whether it is of the machine
vec4 row(int n) { return texelFetch(uParts, ivec2(int(aPart), n), 0); }
${VIEW}vec3 at(int n, float arm) { return vec4(aPoint + aDelta * uMost * arm, 1.0) * mat3x4(row(n), row(n + 1), row(n + 2)); }
void main() {
  vec4 isThere = row(9); vIsThere = isThere.yzw; vRoom = vec3(0.0); vA = vB = vec4(0.0, 0.0, 0.0, 1.0);
  if (isThere.x < 0.5) { gl_Position = vec4(2.0, 2.0, 2.0, 1.0); return; }
  vRoom = at(0, uNow[3].w); vA = seen(at(3, uViewA[3].w), uViewA); vB = seen(at(6, uViewB[3].w), uViewB);
  vec4 now = seen(vRoom, uNow); // in the picture, and then in the window, which shows a part of it
  gl_Position = vec4((now.x + now.w * (1.0 - 2.0 * uFit.z)) / uFit.x - now.w, (now.y - now.w * (1.0 - 2.0 * uFit.w)) / uFit.y + now.w, now.zw);
}`;
const NOTHING = /* glsl */`#version 300 es
precision mediump float; void main() {}`;
// Another paint is a table that gives the new color for each color (paints/).
// The grain hides the steps in the dark gradients. It stands still with the film.
const COMMON = /* glsl */`
uniform sampler3D uPaint; uniform vec4 uFit; uniform float uSeed; uniform bool isPainted;
float grain(vec2 q) { return fract(52.9829189 * fract(dot(q + uSeed * vec2(5.588238, 3.17), vec2(0.06711056, 0.00583715)))) - 0.5; }
vec3 painted(vec3 c) { return isPainted ? texture(uPaint, c * (32.0 / 33.0) + 0.5 / 33.0).rgb : c; }
// A color from its light and its tint, as a picture is kept
vec3 whole(float light, vec2 tint) { tint -= 128.0 / 255.0; return light + vec3(1.402 * tint.y, -0.344136 * tint.x - 0.714136 * tint.y, 1.772 * tint.x); }
// Where the picture ends inside the window, it goes dark towards that edge.
float edge(vec2 uv) {
  vec2 before = clamp(-uFit.zw * 1.6, 0.0, 0.14), after = clamp((uFit.zw + uFit.xy - 1.0) * 1.6, 0.0, 0.14);
  vec2 low = mix(vec2(1.0), smoothstep(vec2(0.0), max(before, 1e-5), uv), step(1e-5, before));
  vec2 high = mix(vec2(1.0), smoothstep(vec2(0.0), max(after, 1e-5), 1.0 - uv), step(1e-5, after));
  return low.x * low.y * high.x * high.y;
}`;
// What a light looks like at a place of the picture: itself, where nothing stands before it (isBody), and its glow, as far as one sees it (isGlow)
const LIGHT = /* glsl */`
uniform sampler2D uSeen; uniform vec2 uSpan[${MOST_LIGHTS}]; uniform vec3 uReach[${MOST_LIGHTS}]; uniform vec4 uFrom[${MOST_LIGHTS}], uTo[${MOST_LIGHTS}], uLight[${MOST_LIGHTS}]; uniform vec3 uStart[${MOST_LIGHTS}], uEnd[${MOST_LIGHTS}], uTint[${MOST_LIGHTS}], uEye;
vec3 shown(int i, vec2 at, vec3 ray, float near, float soft, bool isMirrored, bool isBody, bool isGlow) {
  vec4 a = uFrom[i], b = uTo[i], own = uLight[i]; vec2 way = b.xy - a.xy; float u = clamp(dot(at - a.xy, way) / max(dot(way, way), 1e-9), 0.0, 1.0), d = length(at - a.xy - way * u);
  if (d > (isGlow ? uReach[i].y : uReach[i].z)) return vec3(0.0); // Most of the picture is farther away, also where there are many lights.
  // It is not seen right before the camera, where it would be wider than the window: it comes out of the dark, with a soft edge.
  float close = mix(a.z, b.z, u), r = mix(a.w, b.w, u), broad = r, strength = own.x * (1.0 - smoothstep(0.8, 2.5, close)), cut = own.y, kind = own.z, aside = d, end = u, isBefore = 1.0, e = soft + 0.4 * r * smoothstep(0.6, 1.8, close); // how far the place is from the glow: aside; where that ends: end
  if (kind > 1.5) { // A ring, in the plane that the line stands on
    vec3 line = uEnd[i] - uStart[i]; float along = dot(ray, line), to = dot(uStart[i] - uEye, line) / (abs(along) > 1e-5 ? along : 1e-5);
    aside = d = abs(length(uEye + ray * to - uStart[i]) / own.w - 1.0) * a.w; broad = r = 0.063 * a.w; isBefore = step(0.0, to) * step(to, 1.0);
  } else {
    float narrow = 1.0; // the share of its radius that it has here
    if (kind < 0.5) { // It has a tail, and a head that gets narrow: its glow ends where it is still wide.
      float s = cut + (1.0 - cut) * u * b.z / max(1e-6, (1.0 - u) * a.z + u * b.z), t = s * s * (3.0 - 2.0 * s);
      narrow = s > 0.88 ? sqrt(max(0.0, 1.0 - pow((s - 0.88) / 0.12, 2.0))) : pow(s / 0.88, 1.3);
      broad *= pow(min(s / 0.88, 1.0), 1.3) * 0.81; end = min(u, 0.95 * a.z / (b.z * 0.05 + 0.95 * a.z)); aside = length(at - a.xy - way * end); strength *= t * t;
    }
    r *= narrow; if (isBody && !isMirrored) isBefore = step(near, 1.0 / max(1.0 / mix(a.z, b.z, u) - own.w * narrow * sqrt(max(0.0, 1.0 - pow(min(d / max(r, 1e-6), 1.0), 2.0))), 0.001)); // its surface, and not its middle
  }
  float shine = clamp(strength - 0.9, 0.0, 14.0), all = isBody ? strength * isBefore * (isMirrored ? exp(-1.2 * d * d / max(r * r, 1e-9)) : 1.0 - smoothstep(r - e, r + e, d)) : 0.0;
  if (isGlow && shine > 0.0 && aside < 0.3) {
    float open_ = 1.0;
    if (!isMirrored && kind < 1.5) { // It comes from what is seen of the light, a little before this point and after it.
      float v = (end - uSpan[i].x) / uSpan[i].y, more = 0.014 / max(length(way), 1e-3) / uSpan[i].y; open_ = 0.0;
      for (int j = -2; j <= 2; j++) open_ += (3.0 - abs(float(j))) / 9.0 * textureLod(uSeen, vec2((clamp(v + float(j) * more, 0.0, 1.0) * ${ALONG - 1}.0 + 0.5) / ${ALONG}.0, (float(i) + 0.5) / ${MOST_LIGHTS}.0), 0.0).r;
    }
    vec3 wide = 1.7 / vec3(0.00333, 0.01333, 0.0511), from = 1.0 / (1.0 + exp(clamp((broad - aside) * wide, -51.0, 51.0))), to = 1.0 / (1.0 + exp(clamp((-broad - aside) * wide, -51.0, 51.0)));
    all += shine * open_ * dot(to - from, vec3(0.22, 0.16, 0.10)) * (1.0 - smoothstep(0.14, 0.3, aside));
  }
  return uTint[i] * all;
}
`;
// The glow of all lights. It is soft, and where eight lights are there at once it took a quarter of the time for a frame: so it
// is made in a sixteenth of the points. Its third root takes 10 bits and shows no steps, also between two points.
const MOST_GLOW = '16.0', COARSE = 4;
const GLOW = /* glsl */`#version 300 es
precision highp float; precision highp int; precision highp sampler2D;
in vec2 uv; out vec4 color; uniform vec4 uNow[4]; uniform float uAspect; uniform int uDirect;
${LIGHT}
void main() {
  vec2 at = vec2((uv.x - 0.5) * uAspect, 0.5 - uv.y), to = (at + uNow[3].yz) / uNow[3].x; vec3 sum = vec3(0.0), ray = uNow[0].xyz * to.x + uNow[1].xyz * to.y - uNow[2].xyz;
  for (int i = 0; i < uDirect; i++) sum += shown(i, at, ray, 0.0, 0.0, false, false, true);
  color = vec4(pow(min(sum / ${MOST_GLOW}, 1.0), vec3(1.0 / 3.0)), 1.0);
}`;
const COLORS = /* glsl */`#version 300 es
precision highp float; precision highp int; precision highp sampler2D; precision highp sampler3D;
in vec4 vA, vB; in vec3 vRoom; flat in vec3 vIsThere; out vec4 color;
uniform sampler2D uA, uB, uColorA, uColorB, uAroundA, uAroundB; uniform float uMix, uAspect, uMoved; uniform vec2 uSize;
uniform sampler2D uGlow; uniform float uFloor; uniform int uCount, uDirect, uStrong; uniform vec4 uLine[${MOST_LIGHTS}], uPower[${MOST_LIGHTS}];
uniform vec4 uViewA[4], uViewB[4];
${COMMON}
${VIEW}vec2 place(vec4 c) { return vec2(c.x / c.w * 0.5 + 0.5, 0.5 - 0.5 * c.y / c.w); }
// How near the parts around a place of a picture are (AROUND), against own, in powers of two: 0 where it is as near as that,
// and more where it is nearer. The farthest one of those beside the place, the nearest one of them, and that a little further away
vec3 around(sampler2D map, vec2 at, float own) { return textureLod(map, vec2(at.x, 1.0 - at.y), 0.0).rgb * 7.5 - 12.0 - log2(own); } // A map has its lowest row first.
// How much a point is seen in a picture: not at all behind another part, and hardly beside the edge of one, whose light covers some points around it
float open(vec3 near, vec2 at) {
  if (any(lessThan(at, vec2(0.0))) || any(greaterThan(at, vec2(1.0)))) return 0.0;
  return near.x > 0.084 ? 0.0 : near.x > 0.0172 ? 0.5 : near.y > ${BEFORE} ? 0.02 : near.y > 0.0426 ? 0.35 : 1.0; // 6 % nearer, 1.2 %, 25 %, 3 %
}
// It counts for less and less towards the edge of a picture, or one would see where the picture ends.
float inside(vec2 at) { vec2 far = min(at, 1.0 - at); return clamp(min(far.x, far.y) * 30.0, 0.01, 1.0); }
// The light of a picture with sharp edges between its points (Catmull-Rom without the corners, which weigh next to nothing)
float sharp(sampler2D s, vec2 at) {
  vec2 size = vec2(textureSize(s, 0)), p = at * size, c = floor(p - 0.5) + 0.5, f = p - c;
  vec2 w0 = f * (-0.5 + f * (1.0 - 0.5 * f)), w1 = 1.0 + f * f * (-2.5 + 1.5 * f), w2 = f * (0.5 + f * (2.0 - 1.5 * f)), w3 = f * f * (-0.5 + 0.5 * f), w12 = w1 + w2;
  vec2 a = (c - 1.0) / size, b = (c + w2 / w12) / size, d = (c + 2.0) / size;
  float n = w12.x * w0.y, w = w0.x * w12.y, m = w12.x * w12.y, e = w3.x * w12.y, l = w12.x * w3.y;
  return clamp((textureLod(s, vec2(b.x, a.y), 0.0).r * n + textureLod(s, vec2(a.x, b.y), 0.0).r * w + textureLod(s, b, 0.0).r * m + textureLod(s, vec2(d.x, b.y), 0.0).r * e + textureLod(s, vec2(b.x, d.y), 0.0).r * l) / (n + w + m + e + l), 0.0, 1.0);
}
// Where the picture moves fast, a point of the machine has the colors of the way that it goes while a frame is there, as on a
// film. Without that, its ribs seem to jump. On the wall, the edge of the machine would leave a line beside itself.
vec3 colorOf(sampler2D light, sampler2D tint, vec2 at, vec2 way, float isFast) {
  float own = isFast >= 1.0 ? 0.0 : vIsThere.z > 0.5 ? sharp(light, at) : textureLod(light, at, 0.0).r; // A wall has nothing sharp.
  if (isFast <= 0.0) return whole(own, textureLod(tint, at, 0.0).rg);
  vec3 sum = vec3(0.0); float off = grain(gl_FragCoord.xy); // Neighbors look at other places of the way, or one would see so many edges.
  for (int i = 0; i < 7; i++) { vec2 p = at + way * ((float(i) + 0.5 + off) / 7.0 - 0.5); sum += vec3(textureLod(light, p, 0.0).r, textureLod(tint, p, 0.0).rg) / 7.0; }
  return whole(mix(own, sum.x, isFast), sum.yz);
}
// What lies behind a part, from around it: of 24 places on a spiral those that show it, a little away from the edge, whose
// blur has the color of the part. The nearest ones count for the most. The loop has no way out before its end: with one,
// every point of the window took three times as long, also where nobody asks for this.
vec3 beside(sampler2D map, sampler2D light, sampler2D tint, vec2 at, float own) {
  vec2 e = 1.0 / vec2(textureSize(map, 0)); vec4 sum = vec4(textureLod(light, at, 0.0).r, textureLod(tint, at, 0.0).rg, 1.0) * 1e-6;
  for (int i = 0; i < 24; i++) {
    float t = float(i) * 2.3999632, r = 2.0 * exp2(float(i) * 0.178); vec2 p = clamp(at + e * vec2(cos(t), sin(t)) * (r + 3.0), 0.0, 1.0);
    sum += vec4(textureLod(light, p, 0.0).r, textureLod(tint, p, 0.0).rg, 1.0) * step(around(map, p, own).y, 0.0172) / (r * r * r); // 1.2 % nearer
  }
  return whole(sum.x / sum.w, sum.yz / sum.w);
}
// What lies beyond the edge of a picture: what is there, without the lines that its parts would draw outwards
vec3 beyond(sampler2D light, sampler2D tint, vec2 at) {
  vec3 sum = vec3(0.0);
  for (int i = 0; i < 6; i++) { float t = float(i) * 2.4 + grain(gl_FragCoord.xy) * 6.28; vec2 p = clamp(at + 0.008 * sqrt(float(i) + 0.5) * vec2(cos(t) / uAspect, sin(t)), 0.0, 1.0); sum += vec3(textureLod(light, p, 0.0).r, textureLod(tint, p, 0.0).rg) / 6.0; }
  return whole(sum.x, sum.yz);
}
// The curve of all pictures (art/lib/grade.py), and the way back from it to the light
vec3 tone(vec3 x) { return pow(clamp(x * (2.51 * x + 0.03) / (x * (2.43 * x + 0.59) + 0.14), 0.0, 1.0), vec3(1.0 / 2.2)); }
vec3 light(vec3 c) { vec3 y = pow(clamp(c, 0.0, 0.985), vec3(2.2)), a = 2.51 - 2.43 * y, b = 0.03 - 0.59 * y; return (-b + sqrt(b * b + 0.56 * a * y)) / (2.0 * a); }
bool isFloor() { return abs(vRoom.z - uFloor) < 0.004; }
// How near the floor is to a camera on the way to a point behind it
float floorBefore(vec3 image, vec4 view[4]) {
  float eye = -(view[0].z * view[0].w + view[1].z * view[1].w + view[2].z * view[2].w);
  return ${NEAR.toFixed(2)} * (image.z - eye) / (uFloor - eye) / -dot(view[2], vec4(image, 1.0));
}
${LIGHT}
// The lights of the moment, and what they light up. Each loop has one thing to do and goes through to its end: all of it in
// one loop, with ways out of it, took twice as long.
vec3 lit(vec3 c, vec2 at, float near) {
  vec3 x = light(c), sum = vec3(0.0), got = sum, side = cross(dFdx(vRoom), dFdy(vRoom)); side = normalize(length(side) > 0.0 ? side : vec3(0.0, 0.0, 1.0)); if (dot(side, uEye - vRoom) < 0.0) side = -side;
  for (int i = 0; i < uStrong; i++) {
    vec4 line = uLine[i], power = uPower[i]; vec3 to = uStart[i] - vRoom; to += line.xyz * clamp(-dot(to, line.xyz) * line.w, power.w, 1.0);
    float far = max(length(to), 0.02); got += power.rgb * max(0.0, dot(side, to)) / (far * far * (far + uReach[i].x));
  }
  float soft = 0.7 / uSize.y * uFit.y; vec3 ray = vRoom - uEye, glow = textureLod(uGlow, gl_FragCoord.xy / uSize, 0.0).rgb;
  if (uDirect > 0) sum = glow * glow * glow * ${MOST_GLOW};
  for (int i = 0; i < uDirect; i++) sum += shown(i, at, ray, near, soft, false, true, false);
  if (isFloor()) for (int i = uDirect; i < uCount; i++) sum += shown(i, at, ray, near, soft, true, true, true); // their images in the black floor
  return tone(x * (1.0 + 0.4 * got / (max(x.r, max(x.g, x.b)) + 0.12)) + 0.05 * got + sum);
}
void main() {
  vec2 window = vec2(gl_FragCoord.x, uSize.y - gl_FragCoord.y) / uSize, uv = window * uFit.xy + uFit.zw, a = place(vA), b = place(vB); float bright = edge(uv);
  if (bright <= 0.0) { color = vec4(0.0); return; } // Beyond the picture everything is dark. That is up to a quarter of the window, and took up to half of the time for a frame.
  float na = ${NEAR.toFixed(2)} / vA.w, nb = ${NEAR.toFixed(2)} / vB.w; bool canA = vA.w > ${NEAR.toFixed(2)} && vIsThere.x > 0.5, isInB = vB.w > ${NEAR.toFixed(2)} && vIsThere.y > 0.5, canB = uMix > 0.0 && isInB;
  if (isFloor()) { // What one sees in the black floor is behind it, about as far away as the machine itself is.
    vec3 ray = vRoom - uEye; vec2 way = -uEye.xy; vec3 image = uEye + ray * max(1.0, dot(way, way) / max(dot(ray.xy, way), 1e-3));
    a = place(seen(image, uViewA)); b = place(seen(image, uViewB)); na = floorBefore(image, uViewA); nb = floorBefore(image, uViewB);
  }
  vec3 roundA = around(uAroundA, a, na), roundB = around(uAroundB, b, nb);
  float oa = canA ? open(roundA, a) : 0.0, ob = canB ? open(roundB, b) : 0.0, wa = oa * (1.0 - uMix) * inside(a), wb = ob * uMix * inside(b); vec3 c;
  if (max(oa, ob) > 0.3 && wa + wb > 0.0) {
    // A part that is near has gone on since then, and its blur on the wall must not stay behind: it looks like a second edge.
    if (vIsThere.z < 0.5 && min(wa, wb) > 0.0) { bool isA = roundA.z > ${BEFORE}, isB = roundB.z > ${BEFORE}; if (isA && !isB && ob > 0.3) wa *= 0.01; if (isB && !isA && oa > 0.3) wb *= 0.01; }
    vec2 way = canA && isInB && vIsThere.z > 0.5 ? (b - a) * uMoved : vec2(0.0); float far = length(way * uSize / uFit.xy) / uSize.y, isFast = smoothstep(0.0012, 0.003, far); way *= min(1.0, ${MOST_BLUR} / max(far, 1e-5));
    wa /= wa + wb;
    c = wa > 0.996 ? colorOf(uA, uColorA, a, way, isFast) : wa < 0.004 ? colorOf(uB, uColorB, b, way, isFast) : mix(colorOf(uB, uColorB, b, way, isFast), colorOf(uA, uColorA, a, way, isFast), wa);
  } else { // Neither shows it well.
    bool isFirst = !canB || (canA && (oa == ob ? uMix < 0.5 : oa > ob)); vec2 at = isFirst ? canA ? a : uv : b, in_ = clamp(at, 0.0, 1.0);
    // What is behind a part goes on from beside it, and what is beyond a picture, from its edge.
    if ((canA || canB) && at == in_) c = isFirst ? beside(uAroundA, uA, uColorA, in_, na) : beside(uAroundB, uB, uColorB, in_, nb);
    else c = isFirst ? beyond(uA, uColorA, in_) : beyond(uB, uColorB, in_);
  }
  c = painted(c);
  if (uCount > 0) c = lit(c, vec2((uv.x - 0.5) * uAspect, 0.5 - uv.y), (1.0 - gl_FragCoord.z) / ${NEAR.toFixed(2)});
  color = vec4(c + grain(gl_FragCoord.xy) * (1.6 / 255.0), 1.0) * bright;
}`;
// A picture as it is: one of the small ones that stand for a part of the way
const FLAT = /* glsl */`#version 300 es
precision highp float; precision highp sampler3D;
in vec2 uv; out vec4 color; uniform sampler2D uA, uColorA; uniform mat3 uTo;
${COMMON}
void main() {
  vec3 to = uTo * vec3(uv, 1.0); vec2 at = to.xy / to.z;
  color = vec4(painted(whole(texture(uA, at).r, texture(uColorA, at).rg)) + grain(gl_FragCoord.xy) * (1.6 / 255.0), 1.0) * edge(uv);
}`;
// How near the parts are around each place of a map: what `around` reads. It is made once for a picture, and not for every
// point of the window: a phone was late with half of its frames.
const AROUND = /* glsl */`#version 300 es
precision highp float; precision highp sampler2D;
out vec4 color; uniform sampler2D uDepth;
float near(vec2 way) { return 1.0 - texelFetch(uDepth, clamp(ivec2(floor(gl_FragCoord.xy + way)), ivec2(0), textureSize(uDepth, 0) - 1), 0).r; }
void main() {
  float low = near(vec2(0.0)), high = low, wide = low;
  for (int i = 0; i < 8; i++) {
    float t = float(i) * 0.7853982, n = near(1.5 * vec2(cos(t), sin(t)));
    low = min(low, n); high = max(high, n); wide = max(wide, near(8.0 * vec2(cos(t + 0.39), sin(t + 0.39))));
  }
  color = vec4((log2(max(vec3(low, high, wide), 1e-5)) + 12.0) / 7.5, 1.0);
}`;
// Where the machine leaves a light free: a row for each light, from the first to the last place of it in the picture
const SEEN = /* glsl */`#version 300 es
precision highp float; precision highp sampler2D;
out vec4 color; uniform sampler2D uDepth; uniform float uAspect; uniform vec2 uSpan[${MOST_LIGHTS}]; uniform vec4 uFrom[${MOST_LIGHTS}], uTo[${MOST_LIGHTS}], uLight[${MOST_LIGHTS}];
void main() {
  int i = int(gl_FragCoord.y); float v = clamp(uSpan[i].x + uSpan[i].y * (gl_FragCoord.x - 0.5) / ${ALONG - 1}.0, 0.0, 1.0); vec4 a = uFrom[i], b = uTo[i]; vec2 q = mix(a.xy, b.xy, v);
  float near = (1.0 - texture(uDepth, vec2(q.x / uAspect, q.y) + 0.5).r) / ${NEAR.toFixed(2)}, front = 1.0 / max(1.0 / mix(a.z, b.z, v) - uLight[i].w * 0.97, 0.001);
  // What leaves the picture takes its glow with it, but little by little: one would see an edge in the glow.
  color = vec4((1.0 - smoothstep(0.44, 0.53, abs(q.y))) * (1.0 - smoothstep(-0.06, 0.03, abs(q.x) - 0.5 * uAspect)) * step(near, front), 0.0, 0.0, 1.0);
}`;
// Takes a picture apart into its light, and into its color, which is 128 where there is none.
const SPLIT = /* glsl */`#version 300 es
precision highp float;
in vec2 uv; out vec4 color; uniform sampler2D uFrom; uniform bool isColor;
void main() {
  vec3 c = texture(uFrom, uv).rgb;
  float y = dot(c, vec3(0.299, 0.587, 0.114));
  color = isColor ? vec4((c.b - y) / 1.772 + 128.0 / 255.0, (c.r - y) / 1.402 + 128.0 / 255.0, 0.0, 1.0) : vec4(y, 0.0, 0.0, 1.0);
}`;
const STEPS = 33; // of a paint along each color
const MOST = 9.5e6; // pixels of the canvas: a screen of 3840 x 2160 has 8.3 million
const MAP = { pc: [1440, 720], phone: [640, 1280] }; // how near everything is in a picture

const TINTS = [[1, 0.97, 0.92], [1, 0.56, 0.14], [1, 0.1, 0.06], [1, 0.72, 0.6]]; // of the lights
/** What the points of the picture need to know of a light: its line in the room, how wide it shines, and how far from it one sees anything of it */
export function measure(one) {
  const { kind, strength, radius, start, end, from, to, lens, blur } = one, isRing = kind % 4 > 1.5, line = isRing ? [0, 0, 0] : end.map((n, i) => n - start[i]), long = Math.hypot(...line);
  const across = Math.max((radius + blur[0]) / from[2], (radius + blur[1]) / to[2]) * lens, broad = isRing ? 0.063 * across : across;
  const glow = strength > 0.9 ? Math.log(2000 * (strength - 0.9) * Math.sinh(33.3 * broad)) / 33.3 : 0; // There the widest part of it (shown) is down to 0.0001.
  const power = strength * radius * (1 - smooth(0.8, 2.5, 1 / to[2])); // Right before the camera, a light would show the triangles of what it lights up.
  const wide = Math.max(Math.min(long, 0.6), radius), gives = TINTS[Math.round(one.color)].map((share) => 0.64 * share * power * wide); // the light that falls on the machine
  return { ...one, line, long, gives, wide, body: 1.4 * across + 0.004, reach: across * (kind > 3.5 ? 3.2 : 1.3) + Math.min(0.3, Math.max(0.004, glow)) };
}

/**
 * The lights, those first that light the machine up, and how many these are. Each of them takes its time at every point of
 * the window. So one that gives less than a tenth of the strongest one does it from the places of the strong ones, mostly
 * of the nearest, and one that gives less than a fifth does so in part: nothing jumps where a light gets weaker.
 */
export function sorted(all) {
  const lights = all.filter(({ kind }) => kind < 3.5), amount = ({ gives }) => Math.max(...gives), most = Math.max(1e-9, ...lights.map(amount)), own = lights.map((one) => smooth(0.1, 0.2, amount(one) / most));
  const far = (a, b) => a.start.reduce((sum, n, i) => sum + (n + a.end[i] - b.start[i] - b.end[i]) ** 2, 0.01), given = lights.map(() => [0, 0, 0]); // the square of twice the distance
  lights.forEach((one, i) => {
    const near = lights.map((other, j) => (i === j ? 0 : own[j] / far(one, other))), sum = near.reduce((a, b) => a + b, 0) || 1;
    near.forEach((share, j) => one.gives.forEach((n, color) => { given[j][color] += n * (i === j ? own[i] : (1 - own[i]) * share / sum); }));
  });
  const order = lights.map((one, i) => ({ ...one, gives: given[i], own: own[i] })).sort((a, b) => b.own - a.own);
  return { lights: [...order, ...all.filter(({ kind }) => kind > 3.5)], strong: order.filter((one) => one.own > 0).length };
}

/** The name of what draws. Chromium and Safari tell it through an extension only, and Firefox warns where a page asks for that one. */
function rendererOf(gl) {
  const name = gl.getParameter(gl.RENDERER), names = /^webkit/i.test(name) && gl.getExtension('WEBGL_debug_renderer_info');
  return names ? gl.getParameter(names.UNMASKED_RENDERER_WEBGL) : name;
}

/** Throws where there is no graphics processor that is fast enough. */
export async function createScreen(canvas) {
  // On a phone the pixels are so small that nobody sees a step along an edge, and to smooth them takes a third of the time for a frame.
  const gl = canvas.getContext('webgl2', { alpha: true, antialias: devicePixelRatio < 2.5, depth: true, powerPreference: 'high-performance', failIfMajorPerformanceCaveat: true });
  if (!gl) throw new Error('there is no WebGL 2');
  const renderer = rendererOf(gl);
  if (/swiftshader|llvmpipe|softpipe|swrast|lavapipe|basic render|software/i.test(renderer) && !('ngxFilmAnyway' in window)) {
    throw new Error(`the processor imitates a graphics processor (${renderer})`);
  }
  const shader = (type, source) => {
    const made = gl.createShader(type);
    gl.shaderSource(made, source);
    gl.compileShader(made);
    return made;
  };
  const programOf = (vertex, fragment, places) => {
    const made = gl.createProgram();
    gl.attachShader(made, shader(gl.VERTEX_SHADER, vertex));
    gl.attachShader(made, shader(gl.FRAGMENT_SHADER, fragment));
    places.forEach((name, i) => gl.bindAttribLocation(made, i, name));
    gl.linkProgram(made);
    return made;
  };
  // The programs are made beside the page. Whoever asks for one before it is ready holds the page up, also for a finger.
  const POINT = ['aPoint', 'aDelta', 'aPart'], programs = [programOf(MACHINE, COLORS, POINT), programOf(MACHINE, NOTHING, POINT), programOf(VERTEX, FLAT, ['p']), programOf(VERTEX, SPLIT, ['p']), programOf(VERTEX, SEEN, ['p']), programOf(VERTEX, AROUND, ['p']), programOf(VERTEX, GLOW, ['p'])];
  const parallel = gl.getExtension('KHR_parallel_shader_compile'), isMade = (one) => !parallel || gl.isContextLost() || gl.getProgramParameter(one, parallel.COMPLETION_STATUS_KHR);
  while (!programs.every(isMade)) await new Promise((resolve) => { setTimeout(resolve, 8); });
  const UNITS = { uA: 0, uB: 1, uGlow: 2, uPaint: 3, uFrom: 4, uColorA: 5, uColorB: 6, uParts: 8, uDepth: 9, uSeen: 10, uAroundA: 11, uAroundB: 12 }, SPARE = gl.TEXTURE4; // where a texture is filled, and a picture taken apart
  const [colors, map, flat, split, seen, nearby, glow] = programs.map((program) => {
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) throw new Error(gl.getProgramInfoLog(program) || gl.getAttachedShaders(program)?.map((part) => gl.getShaderInfoLog(part)).join(' ') || 'a shader has failed');
    const at = {};
    gl.useProgram(program);
    for (let i = 0; i < gl.getProgramParameter(program, gl.ACTIVE_UNIFORMS); i++) {
      const { name, type } = gl.getActiveUniform(program, i), place = gl.getUniformLocation(program, name);
      at[name.replace('[0]', '')] = place;
      if ([gl.SAMPLER_2D, gl.SAMPLER_3D].includes(type)) gl.uniform1i(place, UNITS[name]);
    }
    return { program, at };
  });
  gl.useProgram(split.program);
  gl.uniform4f(split.at.uFit, 1, -1, 0, 1); // The first row of a texture is the upper one of the picture.

  const bufferOf = (kind, data) => {
    const made = gl.createBuffer();
    gl.bindBuffer(kind, made);
    gl.bufferData(kind, data, gl.STATIC_DRAW);
    return made;
  };
  const whole = gl.createVertexArray();
  gl.bindVertexArray(whole);
  bufferOf(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]));
  gl.enableVertexAttribArray(0);
  gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);
  const textureOf = (kind = gl.TEXTURE_2D, filter = gl.LINEAR) => {
    const texture = gl.createTexture();
    gl.activeTexture(SPARE);
    gl.bindTexture(kind, texture);
    for (const name of [gl.TEXTURE_MIN_FILTER, gl.TEXTURE_MAG_FILTER]) gl.texParameteri(kind, name, filter);
    for (const name of [gl.TEXTURE_WRAP_S, gl.TEXTURE_WRAP_T, gl.TEXTURE_WRAP_R]) gl.texParameteri(kind, name, gl.CLAMP_TO_EDGE);
    return texture;
  };
  const put = (unit, texture, kind = gl.TEXTURE_2D) => {
    gl.activeTexture(gl.TEXTURE0 + unit);
    gl.bindTexture(kind, texture);
  };
  const open = textureOf(); // where one sees the lights
  gl.texImage2D(gl.TEXTURE_2D, 0, gl.R8, ALONG, MOST_LIGHTS, 0, gl.RED, gl.UNSIGNED_BYTE, null);
  put(UNITS.uSeen, open);
  const glowing = textureOf(); // the glow of the lights
  put(UNITS.uGlow, glowing);
  const paint = textureOf(gl.TEXTURE_3D);
  gl.texImage3D(gl.TEXTURE_3D, 0, gl.RGB8, 1, 1, 1, 0, gl.RGB, gl.UNSIGNED_BYTE, new Uint8Array(4));
  put(UNITS.uPaint, paint, gl.TEXTURE_3D);

  const bench = gl.createFramebuffer(), dark = gl.createFramebuffer(), frameOf = textureOf(); // where a picture is taken apart, and where its map is drawn
  let size = [0, 0], share = Number(window.ngxFilmAnyway ?? 1), isPainted = false, machine = null, parts = null;
  /** Draws the machine at the first of the times, seen by this camera. The others are those of two pictures. */
  function drawMachine({ program, at }, times, fit, camera) {
    gl.useProgram(program);
    put(UNITS.uParts, parts.places);
    if (times.some((time, group) => parts.times[group] !== time)) {
      times.forEach((time, group) => { if (parts.times[group] !== time) putParts(machine, parts.times[group] = time, parts.table, group); });
      gl.texSubImage2D(gl.TEXTURE_2D, 0, 0, 0, machine.parts, ROWS, gl.RGBA, gl.FLOAT, parts.table);
    }
    gl.uniform1f(at.uAspect, machine.aspect);
    gl.uniform1f(at.uMost, machine.most);
    gl.uniform4f(at.uFit, ...fit);
    gl.uniform4fv(at.uNow, camera);
    times.slice(1).forEach((time, i) => gl.uniform4fv(at[['uViewA', 'uViewB'][i]], cameraAt(machine, time)));
    gl.bindVertexArray(parts.shape);
    gl.enable(gl.DEPTH_TEST);
    gl.drawElements(gl.TRIANGLES, machine.faces.length, gl.UNSIGNED_INT, 0);
    gl.disable(gl.DEPTH_TEST);
  }
  /** Gives a texture the room of a map, and draws there how near everything is. */
  function drawMap(texture, isNew, time, camera) {
    const [across, down] = MAP[machine.form];
    if (isNew) {
      gl.activeTexture(SPARE);
      gl.bindTexture(gl.TEXTURE_2D, texture);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.DEPTH_COMPONENT24, across, down, 0, gl.DEPTH_COMPONENT, gl.UNSIGNED_INT, null);
    }
    gl.bindFramebuffer(gl.FRAMEBUFFER, dark);
    gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.DEPTH_ATTACHMENT, gl.TEXTURE_2D, texture, 0);
    gl.viewport(0, 0, across, down);
    gl.clear(gl.DEPTH_BUFFER_BIT);
    drawMachine(map, [time], [1, 1, 0, 0], camera);
  }
  /** Tells a program about the lights. */
  function setLights(at, lights) {
    if (!lights.length) return;
    const all = (name, numbers, of) => at[name] && gl[`uniform${of}fv`](at[name], lights.flatMap(numbers));
    all('uFrom', ({ from: [x, y, far], radius, lens, blur: [one] }) => [x, y, 1 / far, (radius + one) * lens / far], 4);
    all('uTo', ({ to: [x, y, far], radius, lens, blur: [, one] }) => [x, y, 1 / far, (radius + one) * lens / far], 4);
    all('uLight', ({ strength, cut, kind, radius }) => [strength, cut, kind % 4, radius], 4);
    all('uSpan', ({ span: [from, long] }) => [from, Math.max(long, 1e-4)], 2);
    all('uStart', ({ start }) => start, 3);
    all('uEnd', ({ end }) => end, 3);
    all('uTint', ({ color }) => TINTS[Math.round(color)], 3);
    all('uLine', ({ line, long }) => [...line, 1 / Math.max(1e-9, long * long)], 4);
    all('uPower', ({ gives, kind }) => [...gives, kind < 0.5 ? 0.7 : 0], 4);
    all('uReach', ({ wide, reach, body }) => [wide, reach, body], 3);
  }
  const coarse = () => size.map((n) => Math.max(1, Math.ceil(n / COARSE)));
  /** Where a camera is: there all three rows of its view give 0. */
  const eyeOf = (camera) => [0, 1, 2].map((n) => -(camera[n] * camera[3] + camera[4 + n] * camera[7] + camera[8 + n] * camera[11]));
  const SAME = [1, 0, 0, 0, 1, 0, 0, 0, 1];
  /** Draws a picture as it is over the whole canvas. */
  function drawFlat(room, to, fit, turn) {
    gl.viewport(0, 0, ...size);
    gl.useProgram(flat.program);
    put(UNITS.uA, room.light);
    put(UNITS.uColorA, room.tint);
    gl.uniform4f(flat.at.uFit, ...fit);
    gl.uniformMatrix3fv(flat.at.uTo, true, to);
    gl.uniform1f(flat.at.uSeed, turn % 64);
    gl.uniform1i(flat.at.isPainted, isPainted);
    gl.bindVertexArray(whole);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
  }
  return {
    /** The machine of this form, from machine.js. The rooms of the form before it are of no use any more. */
    machine(data) {
      if (parts) {
        gl.deleteVertexArray(parts.shape);
        parts.buffers.forEach((one) => gl.deleteBuffer(one));
        gl.deleteTexture(parts.places);
      }
      machine = data;
      const shape = gl.createVertexArray(), buffers = [];
      gl.bindVertexArray(shape);
      buffers.push(bufferOf(gl.ARRAY_BUFFER, data.points));
      gl.vertexAttribPointer(0, 3, gl.FLOAT, false, 0, 0);
      buffers.push(bufferOf(gl.ARRAY_BUFFER, data.deltas));
      gl.vertexAttribPointer(1, 3, gl.SHORT, true, 0, 0);
      buffers.push(bufferOf(gl.ARRAY_BUFFER, data.owners));
      gl.vertexAttribIPointer(2, 1, gl.UNSIGNED_SHORT, 0, 0);
      [0, 1, 2].forEach((i) => gl.enableVertexAttribArray(i));
      buffers.push(bufferOf(gl.ELEMENT_ARRAY_BUFFER, data.faces));
      gl.bindVertexArray(null);
      const places = textureOf(gl.TEXTURE_2D, gl.NEAREST);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA32F, data.parts, ROWS, 0, gl.RGBA, gl.FLOAT, null);
      parts = { shape, buffers, places, table: new Float32Array(data.parts * ROWS * 4), times: [] }; // `times` are those that the table has.
    },
    /**
     * Room for a picture. `take` puts the colors of a VideoFrame there, or of an ImageBitmap, and `chart` the map of the
     * machine at the time of the picture. The graphics processor reads the frame later than this: it stays open for some
     * frames of the screen (reel.js).
     */
    room: () => ({ light: textureOf(), tint: textureOf(), map: null, around: null, width: 0, height: 0, time: null }),
    take(room, frame) {
      const width = frame.displayWidth ?? frame.width, height = frame.displayHeight ?? frame.height, halves = [[room.light, gl.R8, gl.RED, width, height], [room.tint, gl.RG8, gl.RG, width >> 1, height >> 1]];
      gl.activeTexture(SPARE);
      if (room.width !== width || room.height !== height) {
        for (const [texture, kind, format, w, h] of halves) {
          gl.bindTexture(gl.TEXTURE_2D, texture);
          gl.texImage2D(gl.TEXTURE_2D, 0, kind, w, h, 0, format, gl.UNSIGNED_BYTE, null);
        }
        Object.assign(room, { width, height });
      }
      gl.bindTexture(gl.TEXTURE_2D, frameOf);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA8, gl.RGBA, gl.UNSIGNED_BYTE, frame);
      gl.useProgram(split.program);
      gl.bindVertexArray(whole);
      gl.bindFramebuffer(gl.FRAMEBUFFER, bench);
      halves.forEach(([texture, , , w, h], i) => {
        gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, texture, 0);
        gl.viewport(0, 0, w, h);
        gl.uniform1i(split.at.isColor, i);
        gl.drawArrays(gl.TRIANGLES, 0, 3);
      });
      gl.bindFramebuffer(gl.FRAMEBUFFER, null);
    },
    chart(room, time) {
      if (room.time === time) return; // A larger picture of the same moment has come.
      const isNew = !room.map, [across, down] = MAP[machine.form];
      drawMap(room.map ??= textureOf(gl.TEXTURE_2D, gl.NEAREST), isNew, time, cameraAt(machine, time));
      room.around ??= textureOf(gl.TEXTURE_2D, gl.NEAREST);
      put(UNITS.uFrom, room.around);
      if (isNew) gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGB10_A2, across, down, 0, gl.RGBA, gl.UNSIGNED_INT_2_10_10_10_REV, null);
      gl.bindFramebuffer(gl.FRAMEBUFFER, bench);
      gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, room.around, 0);
      put(UNITS.uFrom, null);
      put(UNITS.uDepth, room.map);
      gl.useProgram(nearby.program);
      gl.bindVertexArray(whole);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
      room.time = time;
      gl.bindFramebuffer(gl.FRAMEBUFFER, null);
    },
    /** Gives the memory of a room back. */
    drop({ light, tint, map: own, around }) {
      [light, tint, own, around].forEach((texture) => gl.deleteTexture(texture));
    },
    /** The colors of a paint as a table of STEPS x STEPS x STEPS, or null for the paint of the pictures */
    paint(table) {
      isPainted = Boolean(table);
      if (!table) return;
      gl.activeTexture(SPARE);
      gl.bindTexture(gl.TEXTURE_3D, paint);
      gl.pixelStorei(gl.UNPACK_ALIGNMENT, 1);
      gl.texImage3D(gl.TEXTURE_3D, 0, gl.RGB8, STEPS, STEPS, STEPS, 0, gl.RGB, gl.UNSIGNED_BYTE, table);
      gl.pixelStorei(gl.UNPACK_ALIGNMENT, 4);
      gl.bindTexture(gl.TEXTURE_3D, null);
      put(UNITS.uPaint, paint, gl.TEXTURE_3D);
    },
    /** The share of the pixels along each side of the screen that are drawn from now on (ease.js) */
    ease(to) { share = to; },
    /** Gives the canvas the pixels of the screen */
    resize() {
      const all = canvas.clientWidth * canvas.clientHeight * devicePixelRatio ** 2, scale = devicePixelRatio * share * Math.min(1, Math.sqrt(MOST / all)), width = Math.round(canvas.clientWidth * scale), height = Math.round(canvas.clientHeight * scale);
      if (width === size[0] && height === size[1]) return;
      size = [canvas.width, canvas.height] = [width, height];
      gl.activeTexture(SPARE);
      gl.bindTexture(gl.TEXTURE_2D, glowing);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGB10_A2, ...coarse(), 0, gl.RGBA, gl.UNSIGNED_INT_2_10_10_10_REV, null);
    },
    /**
     * Shows the machine at a time. Its colors come from the room `a`, and from `b` as far as `k`. `part` is what the window
     * shows of the picture, in shares: how much across and down, and what is left of it and above it. `moved` is the time that
     * has passed in the film since the frame before.
     */
    show({ time, a, b = a, k = 0, part, turn = 0, moved = 0, isLit = true }) {
      const camera = cameraAt(machine, time), { at } = colors, { lights, strong } = sorted(isLit ? lightsAt(machine, time, camera).map(measure) : []), [w, h] = size, direct = lights.filter(({ kind }) => kind < 3.5).length;
      if (lights.length) {
        // Whether a light is seen says the map of the nearer picture, from the place of its camera. The machine hardly moves
        // between the two, and to draw it once more for this alone was half of the work of such a frame.
        const near = k < 0.5 ? a : b, eye = cameraAt(machine, near.time), there = (point) => { const [x, y, far] = seenBy(eye, point); return [x, y, Math.max(far, NEAR)]; };
        gl.bindFramebuffer(gl.FRAMEBUFFER, bench);
        gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, open, 0);
        gl.viewport(0, 0, ALONG, MOST_LIGHTS);
        gl.useProgram(seen.program);
        put(UNITS.uDepth, near.map);
        gl.uniform1f(seen.at.uAspect, machine.aspect);
        setLights(seen.at, lights.map((one) => (one.kind > 3.5 ? one : { ...one, from: there(one.start), to: there(one.end) })));
        gl.bindVertexArray(whole);
        gl.drawArrays(gl.TRIANGLES, 0, 3);
        if (direct) {
          gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, glowing, 0);
          gl.viewport(0, 0, ...coarse());
          gl.useProgram(glow.program);
          gl.uniform4f(glow.at.uFit, ...part);
          gl.uniform1f(glow.at.uAspect, machine.aspect);
          gl.uniform4fv(glow.at.uNow, camera);
          gl.uniform3f(glow.at.uEye, ...eyeOf(camera));
          gl.uniform1i(glow.at.uDirect, direct);
          setLights(glow.at, lights);
          gl.drawArrays(gl.TRIANGLES, 0, 3);
        }
        gl.bindFramebuffer(gl.FRAMEBUFFER, null);
      }
      gl.clear(gl.DEPTH_BUFFER_BIT);
      if (a.time < JOIN && b.time >= JOIN) { // Both are the light in which one place becomes the next.
        drawFlat(a, SAME, part, turn);
        gl.enable(gl.BLEND);
        gl.blendColor(0, 0, 0, k);
        gl.blendFunc(gl.CONSTANT_ALPHA, gl.ONE_MINUS_CONSTANT_ALPHA);
        drawFlat(b, SAME, part, turn);
        gl.disable(gl.BLEND);
        return;
      }
      drawFlat(k < 0.5 ? a : b, SAME, part, turn); // It is seen through the finest gaps between the triangles.
      gl.useProgram(colors.program);
      for (const [name, texture] of [['uA', a.light], ['uB', b.light], ['uColorA', a.tint], ['uColorB', b.tint], ['uAroundA', a.around], ['uAroundB', b.around]]) put(UNITS[name], texture);
      gl.uniform1f(at.uMix, k);
      gl.uniform1f(at.uMoved, a.time === b.time || Math.abs(moved) > JUMP ? 0 : SHUTTER * moved / (b.time - a.time));
      gl.uniform1f(at.uSeed, turn % 64);
      gl.uniform1i(at.isPainted, isPainted);
      gl.uniform2f(at.uSize, w, h);
      gl.uniform3f(at.uEye, ...eyeOf(camera));
      gl.uniform1i(at.uCount, lights.length);
      gl.uniform1i(at.uDirect, direct);
      gl.uniform1i(at.uStrong, strong);
      gl.uniform1f(at.uFloor, machine.floor);
      setLights(at, lights);
      drawMachine(colors, [time, a.time, b.time], part, camera);
    },
    /**
     * Draws each kind of frame once, with the picture of a room for all of them: the way with a light that flies, and the
     * light in which one place becomes the next. A browser makes a program ready for the graphics processor only when it
     * draws with it for the first time. The film is not seen yet then.
     */
    warm(room) {
      this.resize();
      const part = [1, 1, 0, 0], at = (time) => ({ ...room, time });
      let flies = 0;
      while (flies < JOIN && !lightsAt(machine, flies, cameraAt(machine, flies)).some(({ kind }) => kind < 3.5)) flies += 0.2; // and not its image in the floor only
      this.show({ time: flies, a: at(flies - 0.1), b: at(flies + 0.1), k: 0.5, part });
      this.show({ time: JOIN, a: at(JOIN - 0.1), b: at(JOIN + 0.1), k: 0.5, part });
    },
    /** Shows a small picture. `to` is the matrix that takes a place of the window's picture to its place in the room. */
    flat: ({ room, to, part, turn = 0 }) => drawFlat(room, to, part, turn),
  };
}

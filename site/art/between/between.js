// Draws what is between two pictures. Each point of both goes to its place at that time, by the ways that motion.py has
// written down, and the nearer one of two is seen. So the parts of the machine pass each other as they do in a picture of
// that very time, at every frame of a screen, and not as one plane a dozen times a second.
export const VERTEX = `#version 300 es
in vec2 p; out vec2 uv; void main() { uv = p * vec2(0.5, -0.5) + 0.5; gl_Position = vec4(p, 0.0, 1.0); }`;
export const FRAGMENT = `#version 300 es
precision highp float;
in vec2 uv; out vec4 color;
uniform sampler2D uA, uB, uNext, uPrev; uniform float uK, uAspect; uniform int uShow;
// A place of a map: smooth on a surface, and at the edge of a part that of the nearest point, so that nothing is stretched
vec4 mapAt(sampler2D s, vec2 p) {
  vec2 size = vec2(textureSize(s, 0)), q = p * size - 0.5, f = fract(q); ivec2 i = ivec2(floor(q)), m = ivec2(size) - 1;
  vec4 a = texelFetch(s, clamp(i, ivec2(0), m), 0), b = texelFetch(s, clamp(i + ivec2(1, 0), ivec2(0), m), 0), c = texelFetch(s, clamp(i + ivec2(0, 1), ivec2(0), m), 0), d = texelFetch(s, clamp(i + ivec2(1, 1), ivec2(0), m), 0);
  float low = min(min(a.z, b.z), min(c.z, d.z)), high = max(max(a.z, b.z), max(c.z, d.z));
  vec4 w = vec4((1.0 - f.x) * (1.0 - f.y), f.x * (1.0 - f.y), (1.0 - f.x) * f.y, f.x * f.y);
  if (high - low > 0.02 * high) { // the edge goes straight on between the points, and not in steps: one side of it or the other
    vec4 on = step(vec4((low + high) * 0.5), vec4(a.z, b.z, c.z, d.z)); float share = dot(w, on); w *= share >= 0.5 ? on : 1.0 - on; w /= max(1e-6, share >= 0.5 ? share : 1.0 - share);
  }
  return a * w.x + b * w.y + c * w.z + d * w.w;
}
vec2 way(sampler2D s, vec2 p) { vec2 d = mapAt(s, p).xy; return vec2(d.x / uAspect, d.y); }
float near(sampler2D s, vec2 p) { return mapAt(s, p).z; }
vec2 back(sampler2D s, vec2 x, vec2 y, float k) { for (int i = 0; i < 5; i++) y = x - k * way(s, y); return y; }
float miss(sampler2D s, vec2 x, vec2 y, float k) { return length((y + k * way(s, y) - x) * vec2(uAspect, 1.0)); }
// Which of two places in a picture is the one that comes here: one that does come here, and of two the nearer one
const float NO = 0.0012; // of the height: about two pixels of 1920
void choose(sampler2D s, vec2 x, float k, inout vec2 best, inout float off, vec2 other) {
  float m = miss(s, x, other, k); bool isIn = m < NO, was = off < NO;
  if ((isIn && !was) || (isIn && was && near(s, other) > near(s, best) * 1.01) || (!isIn && !was && m < off)) { best = other; off = m; }
}
vec3 sharp(sampler2D s, vec2 at) { // Catmull-Rom in nine reads
  vec2 size = vec2(textureSize(s, 0)), p = at * size, c = floor(p - 0.5) + 0.5, f = p - c;
  vec2 w0 = f * (-0.5 + f * (1.0 - 0.5 * f)), w1 = 1.0 + f * f * (-2.5 + 1.5 * f), w2 = f * (0.5 + f * (2.0 - 1.5 * f)), w3 = f * f * (-0.5 + 0.5 * f), w12 = w1 + w2;
  vec2 a = (c - 1.0) / size, b = (c + w2 / w12) / size, d = (c + 2.0) / size;
  vec3 r = texture(s, vec2(a.x, a.y)).rgb * w0.x * w0.y + texture(s, vec2(b.x, a.y)).rgb * w12.x * w0.y + texture(s, vec2(d.x, a.y)).rgb * w3.x * w0.y
    + texture(s, vec2(a.x, b.y)).rgb * w0.x * w12.y + texture(s, vec2(b.x, b.y)).rgb * w12.x * w12.y + texture(s, vec2(d.x, b.y)).rgb * w3.x * w12.y
    + texture(s, vec2(a.x, d.y)).rgb * w0.x * w3.y + texture(s, vec2(b.x, d.y)).rgb * w12.x * w3.y + texture(s, vec2(d.x, d.y)).rgb * w3.x * w3.y;
  return clamp(r, 0.0, 1.0);
}
float hidden = 0.0; // how many of the places are seen in one of the two pictures only
vec3 seenAt(vec2 uv) {
  float k = uK, h = 1.0 - k;
  vec2 y = back(uNext, uv, uv, k), z = back(uPrev, uv, uv, h); float my = miss(uNext, uv, y, k), mz = miss(uPrev, uv, z, h);
  vec2 y0 = y, z0 = z;
  choose(uNext, uv, k, y, my, back(uNext, uv, z0 + way(uPrev, z0), k));
  choose(uPrev, uv, h, z, mz, back(uPrev, uv, y0 + way(uNext, y0), h));
  // what is near and moves over this place from a side
  for (int i = 0; i < 4; i++) {
    vec2 e = vec2(i == 0 ? 1.0 : i == 1 ? -1.0 : 0.0, i == 2 ? 1.0 : i == 3 ? -1.0 : 0.0) * vec2(1.0 / uAspect, 1.0) * 0.008;
    choose(uNext, uv, k, y, my, back(uNext, uv, uv + e, k)); choose(uPrev, uv, h, z, mz, back(uPrev, uv, uv + e, h));
  }
  bool inA = my < NO && all(greaterThanEqual(y, vec2(0.0))) && all(lessThanEqual(y, vec2(1.0))), inB = mz < NO && all(greaterThanEqual(z, vec2(0.0))) && all(lessThanEqual(z, vec2(1.0)));
  float na = near(uNext, y), nb = near(uPrev, z), m = k;
  if (!inA && !inB) m = my < mz ? 0.0 : 1.0;
  else if (inA != inB) m = inA ? 0.0 : 1.0;
  else if (abs(na - nb) > 0.03 * max(na, nb)) m = na > nb ? 0.0 : 1.0;
  if (m != k) hidden += 1.0;
  if (m == 0.0) return sharp(uA, y);
  if (m == 1.0) return sharp(uB, z);
  return mix(sharp(uA, y), sharp(uB, z), m);
}
void main() {
  if (uShow == 2) { color = vec4(mix(texture(uA, uv).rgb, texture(uB, uv).rgb, uK), 1.0); return; }
  if (uShow == 3) { color = vec4(seenAt(uv), 1.0); return; }
  // four places in a pixel, so that the edges of the parts are as smooth as in a photograph
  vec2 p = 1.0 / vec2(textureSize(uA, 0)); vec3 sum = vec3(0.0);
  sum += seenAt(uv + p * vec2(0.125, 0.375)); sum += seenAt(uv + p * vec2(-0.375, 0.125)); sum += seenAt(uv + p * vec2(-0.125, -0.375)); sum += seenAt(uv + p * vec2(0.375, -0.125));
  color = vec4(sum / 4.0, hidden > 0.0 ? 1.0 : 0.0);
}`;
// Single points beside an edge, where a place is seen in one picture only, get the middle value of those around them.
const CLEAN = `#version 300 es
precision highp float;
in vec2 uv; out vec4 color; uniform sampler2D uFrom;
#define S(a, b) { vec3 t = min(a, b); b = max(a, b); a = t; }
void main() {
  ivec2 at = ivec2(vec2(uv.x, 1.0 - uv.y) * vec2(textureSize(uFrom, 0))), m = textureSize(uFrom, 0) - 1; vec4 own = texelFetch(uFrom, at, 0); float edge = 0.0, like = -1.0; vec3 v[9]; int n = 0;
  for (int y = -1; y <= 1; y++) for (int x = -1; x <= 1; x++) { vec4 c = texelFetch(uFrom, clamp(at + ivec2(x, y), ivec2(0), m), 0); v[n++] = c.rgb; edge = max(edge, c.a); like += step(length(c.rgb - own.rgb), 0.09); }
  if (edge < 0.5 || like > 2.5) { color = own; return; } // three others like it: a letter or an edge, and no single point
  S(v[1], v[2]) S(v[4], v[5]) S(v[7], v[8]) S(v[0], v[1]) S(v[3], v[4]) S(v[6], v[7]) S(v[1], v[2]) S(v[4], v[5]) S(v[7], v[8]) S(v[0], v[3]) S(v[5], v[8]) S(v[4], v[7]) S(v[3], v[6]) S(v[1], v[4]) S(v[2], v[5]) S(v[4], v[7]) S(v[4], v[2]) S(v[6], v[4]) S(v[4], v[2])
  // only what stands out from everything around it
  color = vec4(v[4], own.a);
}`;
export function createBetween(gl) {
  const shader = (type, source) => { const s = gl.createShader(type); gl.shaderSource(s, source); gl.compileShader(s); if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) throw new Error(gl.getShaderInfoLog(s)); return s; };
  const p = gl.createProgram(); gl.attachShader(p, shader(gl.VERTEX_SHADER, VERTEX)); gl.attachShader(p, shader(gl.FRAGMENT_SHADER, FRAGMENT)); gl.bindAttribLocation(p, 0, 'p'); gl.linkProgram(p);
  if (!gl.getProgramParameter(p, gl.LINK_STATUS)) throw new Error(gl.getProgramInfoLog(p));
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer()); gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW); gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);
  gl.useProgram(p); ['uA', 'uB', 'uNext', 'uPrev'].forEach((n, i) => gl.uniform1i(gl.getUniformLocation(p, n), i));
  const clean = gl.createProgram(); gl.attachShader(clean, shader(gl.VERTEX_SHADER, VERTEX)); gl.attachShader(clean, shader(gl.FRAGMENT_SHADER, CLEAN)); gl.bindAttribLocation(clean, 0, 'p'); gl.linkProgram(clean); if (!gl.getProgramParameter(clean, gl.LINK_STATUS)) throw new Error(gl.getProgramInfoLog(clean));
  const bench = [0, 1].map(() => ({ frame: gl.createFramebuffer(), texture: null, w: 0, h: 0 }));
  const onto = (b, w, h) => { if (b.w !== w || b.h !== h) { b.texture = texture(); for (const n of [gl.TEXTURE_MIN_FILTER, gl.TEXTURE_MAG_FILTER]) gl.texParameteri(gl.TEXTURE_2D, n, gl.NEAREST); gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA8, w, h, 0, gl.RGBA, gl.UNSIGNED_BYTE, null); gl.bindFramebuffer(gl.FRAMEBUFFER, b.frame); gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, b.texture, 0); Object.assign(b, { w, h }); } gl.bindFramebuffer(gl.FRAMEBUFFER, b.frame); gl.viewport(0, 0, w, h); };
  const [uK, uAspect, uShow] = ['uK', 'uAspect', 'uShow'].map((n) => gl.getUniformLocation(p, n));
  function texture() { const t = gl.createTexture(); gl.activeTexture(gl.TEXTURE7); gl.bindTexture(gl.TEXTURE_2D, t); for (const n of [gl.TEXTURE_MIN_FILTER, gl.TEXTURE_MAG_FILTER]) gl.texParameteri(gl.TEXTURE_2D, n, gl.LINEAR); for (const n of [gl.TEXTURE_WRAP_S, gl.TEXTURE_WRAP_T]) gl.texParameteri(gl.TEXTURE_2D, n, gl.CLAMP_TO_EDGE); return t; }
  return {
    picture(source) { const t = texture(); gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA8, gl.RGBA, gl.UNSIGNED_BYTE, source); return t; },
    motion(half, w, h) { const t = texture(); gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA16F, w, h, 0, gl.RGBA, gl.HALF_FLOAT, half); return t; },
    draw(...what) { // The first pictures into a new buffer come out upside down (ANGLE on Metal), so it is drawn a second time.
      const isNew = bench[0].w !== gl.drawingBufferWidth || bench[0].h !== gl.drawingBufferHeight; this.once(...what); if (isNew) this.once(...what);
    },
    once(a, b, next, prev, k, show = 0) {
      const w = gl.drawingBufferWidth, h = gl.drawingBufferHeight; gl.viewport(0, 0, w, h); gl.disable(gl.BLEND); gl.useProgram(p); onto(bench[0], w, h);
      [a, b, next, prev].forEach((t, i) => { gl.activeTexture(gl.TEXTURE0 + i); gl.bindTexture(gl.TEXTURE_2D, t); }); gl.uniform1f(uK, k); gl.uniform1i(uShow, show); gl.uniform1f(uAspect, w / h); gl.drawArrays(gl.TRIANGLES, 0, 3);
      gl.useProgram(clean); gl.activeTexture(gl.TEXTURE0);
      onto(bench[1], w, h); gl.bindTexture(gl.TEXTURE_2D, bench[0].texture); gl.drawArrays(gl.TRIANGLES, 0, 3);
      gl.bindFramebuffer(gl.FRAMEBUFFER, null); gl.viewport(0, 0, w, h); gl.bindTexture(gl.TEXTURE_2D, bench[1].texture); gl.drawArrays(gl.TRIANGLES, 0, 3);
    },
  };
}

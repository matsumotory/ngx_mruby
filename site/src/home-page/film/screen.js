// The canvas of the film. It shows a picture of the reel, or two that follow
// each other laid over each other, and over them a sharp picture while the
// film rests. player.js says which part of them the window shows.
//
// Where the camera moves, two pictures that only lie over each other show each
// edge twice. So both move to the place between them first: for each picture
// there is a matrix that takes a place in it to that in the next one
// (art/film/moves.py). What is nearer or farther than most of the picture still
// lies a little beside itself, and both together have an eighth less of the edges
// than one. So one picture takes the place of the other in the middle fifth of the
// way only, and before and after it one sees a single one.
// The same matrices take a picture that is there on while the next ones are late.
//
// A picture of the reel is kept as its light in full and its color in a quarter
// of the pixels, as the file has it. So it takes 1.5 bytes a pixel and not 4:
// two dozen pictures of 3840 x 1920 fit into the memory of a tablet.
import { smooth } from './curve.js';

const VERTEX = /* glsl */`#version 300 es
in vec2 p; out vec2 uv; uniform highp vec4 uFit;
void main() { uv = (p * vec2(0.5, -0.5) + 0.5) * uFit.xy + uFit.zw; gl_Position = vec4(p, 0.0, 1.0); }`;
// Another paint is a table that gives the new color for each color (paints/).
// The grain hides the steps in the dark gradients. It stands still with the film.
const FRAGMENT = /* glsl */`#version 300 es
precision highp float; precision highp sampler3D;
in vec2 uv; out vec4 color;
uniform sampler2D uA, uB, uSharp, uColorA, uColorB; uniform sampler3D uPaint; uniform vec4 uMix, uFit; uniform mat3 uToA, uToB; uniform float uSeed;
float grain(vec2 q) { return fract(52.9829189 * fract(dot(q + uSeed * vec2(5.588238, 3.17), vec2(0.06711056, 0.00583715)))) - 0.5; }
// The edges get back what the smoothing between the pixels of a picture takes from them.
float crisp(sampler2D s, vec2 at) {
  float c = texture(s, at).r;
  vec2 x = vec2(1.0 / float(textureSize(s, 0).x), 0.0), y = vec2(0.0, 1.0 / float(textureSize(s, 0).y));
  float n = texture(s, at - y).r, e = texture(s, at + x).r, w = texture(s, at - x).r, d = texture(s, at + y).r;
  return clamp(c + (4.0 * c - n - e - w - d) * 0.16, min(c, min(min(n, e), min(w, d))), max(c, max(max(n, e), max(w, d))));
}
vec3 seen(sampler2D light, sampler2D tint, vec2 at) {
  vec2 c = texture(tint, at).rg - 128.0 / 255.0;
  return crisp(light, at) + vec3(1.402 * c.y, -0.344136 * c.x - 0.714136 * c.y, 1.772 * c.x);
}
vec2 moved(mat3 by) { vec3 to = by * vec3(uv, 1.0); return to.xy / to.z; }
void main() {
  vec3 picture = uMix.x < 0.004 ? seen(uA, uColorA, moved(uToA)) : uMix.x > 0.996 ? seen(uB, uColorB, moved(uToB)) : mix(seen(uA, uColorA, moved(uToA)), seen(uB, uColorB, moved(uToB)), uMix.x);
  if (uMix.y > 0.0) picture = mix(picture, texture(uSharp, uv).rgb, uMix.y);
  // Where the picture ends inside the window, it goes dark towards that edge.
  vec2 before = clamp(-uFit.zw * 1.6, 0.0, 0.14), after = clamp((uFit.zw + uFit.xy - 1.0) * 1.6, 0.0, 0.14);
  vec2 low = mix(vec2(1.0), smoothstep(vec2(0.0), max(before, 1e-5), uv), step(1e-5, before));
  vec2 high = mix(vec2(1.0), smoothstep(vec2(0.0), max(after, 1e-5), 1.0 - uv), step(1e-5, after));
  if (uMix.w > 0.0) picture = mix(picture, texture(uPaint, picture * (32.0 / 33.0) + 0.5 / 33.0).rgb, uMix.w);
  color = vec4(picture + grain(gl_FragCoord.xy) * (1.6 / 255.0), 1.0) * low.x * low.y * high.x * high.y;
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

const times = (a, b) => a.map((_, i) => [0, 1, 2].reduce((sum, k) => sum + a[i - (i % 3) + k] * b[k * 3 + (i % 3)], 0)); // two matrices, by rows
const inverse = ([a, b, c, d, e, f, g, h, i]) => [e * i - f * h, c * h - b * i, b * f - c * e, f * g - d * i, a * i - c * g, c * d - a * f, d * h - e * g, b * g - a * h, a * e - b * d];
const STILL = [1, 0, 0, 0, 1, 0, 0, 0, 1];
/** The way from a picture to the next one, as far as `share`. `move` are the eight numbers of moves.py. */
const wayOf = (move, share) => STILL.map((one, i) => one + share * (move[i] ?? 0) / 1e5);
/** Where a place between two pictures is in each of them. `k` is how far it is on the way from the first one. */
export function between(move, k) {
  const back = inverse(wayOf(move, k));
  return [back, times(wayOf(move, 1), back)];
}
export const FAR = 12;  // pictures over which one that is there stands in for a late one
const BESIDE = 0.08;    // how far beside its edges a picture is looked for, in shares of its size
const isBeside = ([a, b, c, d, e, f, g, h, i]) => [[0, 0], [1, 0], [0, 1], [1, 1]].some(([x, y]) => {
  const w = g * x + h * y + i;
  return !(w > 0) || [(a * x + b * y + c) / w, (d * x + e * y + f) / w].some((at) => at < -BESIDE || at > 1 + BESIDE);
});
/**
 * Where a place of the film is in the picture `from`, some pictures before it or after it: the one that is there while
 * those of the moment are late. It goes on as the camera does, up to where too much of the window is beside it.
 */
export function carried(moves, from, place) {
  let way = STILL;
  for (let here = from, n = 0; here !== place && n < FAR; n++) {
    const next = place > here ? Math.min(place, Math.floor(here) + 1) : Math.max(place, Math.ceil(here) - 1), i = Math.floor(Math.min(here, next));
    const onTo = (to) => times(way, times(wayOf(moves[i] ?? [], here - i), inverse(wayOf(moves[i] ?? [], to - i)))), further = onTo(next);
    if (isBeside(further)) { // It stops at that edge, and does not go back to a place before it.
      let [near, far] = [here, next];
      for (let halves = 0; halves < 8; halves++) {
        const half = (near + far) / 2;
        if (isBeside(onTo(half))) far = half;
        else near = half;
      }
      return onTo(near);
    }
    [way, here] = [further, next];
  }
  return way;
}

/** The name of what draws. Chromium and Safari tell it through an extension only, and Firefox warns where a page asks for that one. */
function rendererOf(gl) {
  const name = gl.getParameter(gl.RENDERER), names = /^webkit/i.test(name) && gl.getExtension('WEBGL_debug_renderer_info');
  return names ? gl.getParameter(names.UNMASKED_RENDERER_WEBGL) : name;
}

/** Throws where there is no graphics processor that is fast enough. */
export async function createScreen(canvas) {
  const gl = canvas.getContext('webgl2', { alpha: true, antialias: false, depth: false, powerPreference: 'high-performance', failIfMajorPerformanceCaveat: true });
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
  const programOf = (fragment) => {
    const made = gl.createProgram();
    gl.attachShader(made, shader(gl.VERTEX_SHADER, VERTEX));
    gl.attachShader(made, shader(gl.FRAGMENT_SHADER, fragment));
    gl.bindAttribLocation(made, 0, 'p');
    gl.linkProgram(made);
    return made;
  };
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
  gl.enableVertexAttribArray(0);
  gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);
  // Both programs are made beside the page. Whoever asks for one before it is ready holds the page up, also for a finger.
  const split = programOf(SPLIT), program = programOf(FRAGMENT), parallel = gl.getExtension('KHR_parallel_shader_compile');
  const isMade = (one) => !parallel || gl.isContextLost() || gl.getProgramParameter(one, parallel.COMPLETION_STATUS_KHR);
  while (!isMade(split) || !isMade(program)) await new Promise((resolve) => { setTimeout(resolve, 8); });
  for (const one of [split, program]) {
    if (!gl.getProgramParameter(one, gl.LINK_STATUS)) throw new Error(gl.getProgramInfoLog(one) || gl.getAttachedShaders(one)?.map((part) => gl.getShaderInfoLog(part)).join(' ') || 'the graphics processor does not take the programs of the film');
  }
  const isColor = gl.getUniformLocation(split, 'isColor');
  gl.useProgram(split);
  gl.uniform1i(gl.getUniformLocation(split, 'uFrom'), 4);
  gl.uniform4f(gl.getUniformLocation(split, 'uFit'), 1, -1, 0, 1); // The first row of a texture is the upper one of the picture.
  gl.useProgram(program);
  const at = (name) => gl.getUniformLocation(program, name);
  const [fit, mixing, seed, toA, toB] = ['uFit', 'uMix', 'uSeed', 'uToA', 'uToB'].map(at);
  Object.entries({ uA: 0, uB: 1, uSharp: 2, uPaint: 3, uColorA: 5, uColorB: 6 }).forEach(([name, i]) => gl.uniform1i(at(name), i));
  const SPARE = gl.TEXTURE4; // where a texture is filled, and a picture taken apart

  const smoothTexture = (kind) => {
    const texture = gl.createTexture();
    gl.activeTexture(SPARE);
    gl.bindTexture(kind, texture);
    for (const name of [gl.TEXTURE_MIN_FILTER, gl.TEXTURE_MAG_FILTER]) gl.texParameteri(kind, name, gl.LINEAR);
    for (const name of [gl.TEXTURE_WRAP_S, gl.TEXTURE_WRAP_T, gl.TEXTURE_WRAP_R]) gl.texParameteri(kind, name, gl.CLAMP_TO_EDGE);
    return texture;
  };
  const paint = smoothTexture(gl.TEXTURE_3D);
  gl.texImage3D(gl.TEXTURE_3D, 0, gl.RGB8, 1, 1, 1, 0, gl.RGB, gl.UNSIGNED_BYTE, new Uint8Array(4));
  gl.activeTexture(gl.TEXTURE3);
  gl.bindTexture(gl.TEXTURE_3D, paint);

  const bench = gl.createFramebuffer(), whole = smoothTexture(gl.TEXTURE_2D); // for the picture that is being taken apart
  let size = [0, 0], isPainted = false;
  const upload = (texture, picture) => {
    gl.activeTexture(SPARE);
    gl.bindTexture(gl.TEXTURE_2D, texture);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA8, gl.RGBA, gl.UNSIGNED_BYTE, picture);
  };
  return {
    /** A texture for a sharp picture, and `put` gives it one. */
    texture: () => smoothTexture(gl.TEXTURE_2D),
    put: upload,
    /** Room for a picture of the reel. `take` puts a VideoFrame there, or an ImageBitmap. */
    room: () => ({ light: smoothTexture(gl.TEXTURE_2D), tint: smoothTexture(gl.TEXTURE_2D), width: 0, height: 0 }),
    take(room, frame) {
      const width = frame.displayWidth ?? frame.width, height = frame.displayHeight ?? frame.height, parts = [[room.light, gl.R8, gl.RED, width, height], [room.tint, gl.RG8, gl.RG, width >> 1, height >> 1]];
      gl.activeTexture(SPARE);
      if (room.width !== width || room.height !== height) {
        for (const [texture, kind, format, w, h] of parts) {
          gl.bindTexture(gl.TEXTURE_2D, texture);
          gl.texImage2D(gl.TEXTURE_2D, 0, kind, w, h, 0, format, gl.UNSIGNED_BYTE, null);
        }
        Object.assign(room, { width, height });
      }
      upload(whole, frame);
      gl.useProgram(split);
      gl.bindFramebuffer(gl.FRAMEBUFFER, bench);
      parts.forEach(([texture, , , w, h], i) => {
        gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, texture, 0);
        gl.viewport(0, 0, w, h);
        gl.uniform1i(isColor, i);
        gl.drawArrays(gl.TRIANGLES, 0, 3);
      });
      gl.bindFramebuffer(gl.FRAMEBUFFER, null);
      gl.useProgram(program);
    },
    /** Gives the memory of a room back. */
    drop({ light, tint }) {
      gl.deleteTexture(light);
      gl.deleteTexture(tint);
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
      gl.activeTexture(gl.TEXTURE3);
      gl.bindTexture(gl.TEXTURE_3D, paint);
    },
    /** Gives the canvas the pixels of the screen */
    resize() {
      const all = canvas.clientWidth * canvas.clientHeight * devicePixelRatio ** 2, scale = devicePixelRatio * Math.min(1, Math.sqrt(MOST / all)), width = Math.round(canvas.clientWidth * scale), height = Math.round(canvas.clientHeight * scale);
      if (width === size[0] && height === size[1]) return;
      size = [canvas.width, canvas.height] = [width, height];
    },
    /**
     * Shows `a`, or `b` over it as far as `k`. `sharp` is a texture that lies
     * over both as far as `clear`. The textures can have different sizes.
     * `ways` are the matrices that say where a place of the window is in `a` and in `b` (between() and carried()).
     * `part` is what the window shows of them, in shares: how much across and
     * down, and what is left of it and above it.
     */
    show({ a, b = a, k = 0, ways = [STILL, STILL], sharp = null, clear = 0, part, turn = 0 }) {
      gl.viewport(0, 0, ...size);
      for (const [i, texture] of [[0, a.light], [1, b.light], [2, sharp ?? a.light], [5, a.tint], [6, b.tint]]) {
        gl.activeTexture(gl.TEXTURE0 + i);
        gl.bindTexture(gl.TEXTURE_2D, texture);
      }
      gl.uniform4f(fit, ...part);
      ways.forEach((matrix, i) => gl.uniformMatrix3fv([toA, toB][i], true, matrix));
      gl.uniform4f(mixing, smooth(0.4, 0.6, k), sharp ? clear : 0, 0, isPainted ? 1 : 0);
      gl.uniform1f(seed, turn % 64);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
    },
  };
}

// The canvas of the film. It shows a picture of the reel, or two that follow
// each other laid over each other, and over them a sharp picture while the
// film rests. player.js says which part of them the window shows.
//
// Where the camera moves, two pictures that only lie over each other show each
// edge twice. So both move to the place between them first: for each picture
// there is a matrix that takes a place in it to that in the next one
// (art/film/moves.py). What is nearer or farther than most of the picture still
// lies a little beside itself. So one picture takes the place of the other in the
// middle half of the way only, and before and after it one sees a single one.
import { smooth } from './curve.js';

const VERTEX = /* glsl */`#version 300 es
in vec2 p; out vec2 uv; uniform highp vec4 uFit;
void main() { uv = (p * vec2(0.5, -0.5) + 0.5) * uFit.xy + uFit.zw; gl_Position = vec4(p, 0.0, 1.0); }`;
// Another paint is a table that gives the new color for each color (paints/).
// The grain hides the steps in the dark gradients. It stands still with the film.
const FRAGMENT = /* glsl */`#version 300 es
precision highp float; precision highp sampler3D;
in vec2 uv; out vec4 color;
uniform sampler2D uA, uB, uSharp; uniform sampler3D uPaint; uniform vec4 uMix, uFit; uniform mat3 uToA, uToB; uniform float uSeed;
float grain(vec2 q) { return fract(52.9829189 * fract(dot(q + uSeed * vec2(5.588238, 3.17), vec2(0.06711056, 0.00583715)))) - 0.5; }
vec3 crisp(sampler2D s, vec2 at) {
  vec2 x = vec2(1.0 / float(textureSize(s, 0).x), 0.0), y = vec2(0.0, 1.0 / float(textureSize(s, 0).y));
  vec3 c = texture(s, at).rgb, n = texture(s, at - y).rgb, e = texture(s, at + x).rgb, w = texture(s, at - x).rgb, d = texture(s, at + y).rgb;
  vec3 low = min(c, min(min(n, e), min(w, d))), high = max(c, max(max(n, e), max(w, d)));
  return clamp(c + (4.0 * c - n - e - w - d) * 0.16, low, high);
}
vec2 moved(mat3 by) { vec3 to = by * vec3(uv, 1.0); return to.xy / to.z; }
void main() {
  vec3 picture = uMix.x < 0.004 ? crisp(uA, moved(uToA)) : uMix.x > 0.996 ? crisp(uB, moved(uToB)) : mix(crisp(uA, moved(uToA)), crisp(uB, moved(uToB)), uMix.x);
  if (uMix.y > 0.0) picture = mix(picture, texture(uSharp, uv).rgb, uMix.y);
  // Where the picture ends inside the window, it goes dark towards that edge.
  vec2 before = clamp(-uFit.zw * 1.6, 0.0, 0.14), after = clamp((uFit.zw + uFit.xy - 1.0) * 1.6, 0.0, 0.14);
  vec2 low = mix(vec2(1.0), smoothstep(vec2(0.0), max(before, 1e-5), uv), step(1e-5, before));
  vec2 high = mix(vec2(1.0), smoothstep(vec2(0.0), max(after, 1e-5), 1.0 - uv), step(1e-5, after));
  float seen = low.x * low.y * high.x * high.y;
  if (uMix.w > 0.0) picture = mix(picture, texture(uPaint, picture * (32.0 / 33.0) + 0.5 / 33.0).rgb, uMix.w);
  color = vec4(picture + grain(gl_FragCoord.xy) * (1.6 / 255.0), 1.0) * uMix.z * seen;
}`;
const STEPS = 33; // of a paint along each color

const times = (a, b) => a.map((_, i) => [0, 1, 2].reduce((sum, k) => sum + a[i - (i % 3) + k] * b[k * 3 + (i % 3)], 0)); // two matrices, by rows
const inverse = ([a, b, c, d, e, f, g, h, i]) => [e * i - f * h, c * h - b * i, b * f - c * e, f * g - d * i, a * i - c * g, c * d - a * f, d * h - e * g, b * g - a * h, a * e - b * d];
/** Where a place between two pictures is in each of them. `move` are the eight numbers of moves.py, and `k` is how far it is on the way. */
export function between(move, k) {
  const part = (share) => [1, 0, 0, 0, 1, 0, 0, 0, 1].map((one, i) => one + share * (move[i] ?? 0) / 1e5), back = inverse(part(k));
  return [back, times(part(1), back)];
}

/** The name of what draws. Chromium and Safari tell it through an extension only, and Firefox warns where a page asks for that one. */
function rendererOf(gl) {
  const name = gl.getParameter(gl.RENDERER), names = /^webkit/i.test(name) && gl.getExtension('WEBGL_debug_renderer_info');
  return names ? gl.getParameter(names.UNMASKED_RENDERER_WEBGL) : name;
}

/** Throws where there is no graphics processor that is fast enough. */
export function createScreen(canvas) {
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
    if (!gl.getShaderParameter(made, gl.COMPILE_STATUS)) throw new Error(gl.getShaderInfoLog(made));
    return made;
  };
  const program = gl.createProgram();
  gl.attachShader(program, shader(gl.VERTEX_SHADER, VERTEX));
  gl.attachShader(program, shader(gl.FRAGMENT_SHADER, FRAGMENT));
  gl.linkProgram(program);
  gl.useProgram(program);
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
  const place = gl.getAttribLocation(program, 'p');
  gl.enableVertexAttribArray(place);
  gl.vertexAttribPointer(place, 2, gl.FLOAT, false, 0, 0);
  const at = (name) => gl.getUniformLocation(program, name);
  const [fit, mixing, seed, toA, toB] = ['uFit', 'uMix', 'uSeed', 'uToA', 'uToB'].map(at);
  ['uA', 'uB', 'uSharp', 'uPaint'].forEach((name, i) => gl.uniform1i(at(name), i));
  const SPARE = gl.TEXTURE4; // where a texture is filled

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

  let size = [0, 0], isPainted = false;
  return {
    /** A texture for pictures. `put` gives it one: an ImageBitmap, an image or a VideoFrame. */
    texture: () => smoothTexture(gl.TEXTURE_2D),
    put(texture, picture) {
      gl.activeTexture(SPARE);
      gl.bindTexture(gl.TEXTURE_2D, texture);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA8, gl.RGBA, gl.UNSIGNED_BYTE, picture);
    },
    /** Gives the memory of a texture back. */
    drop: (texture) => gl.deleteTexture(texture),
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
    /** `most`: the pixels of the canvas for one of CSS, at most */
    resize(most) {
      const scale = Math.min(devicePixelRatio, most), width = Math.round(canvas.clientWidth * scale), height = Math.round(canvas.clientHeight * scale);
      if (width === size[0] && height === size[1]) return;
      size = [canvas.width, canvas.height] = [width, height];
    },
    /**
     * Shows `a`, or `b` over it as far as `k`. `sharp` is a texture that lies
     * over both as far as `clear`. The textures can have different sizes.
     * `move` is how `a` lies over `b`.
     * `part` is what the window shows of them, in shares: how much across and
     * down, and what is left of it and above it.
     */
    show({ a, b = a, k = 0, move = [], sharp = a, clear = 0, part, turn = 0 }) {
      gl.viewport(0, 0, ...size);
      [a, b, sharp].forEach((texture, i) => {
        gl.activeTexture(gl.TEXTURE0 + i);
        gl.bindTexture(gl.TEXTURE_2D, texture);
      });
      gl.uniform4f(fit, ...part);
      between(move, k).forEach((matrix, i) => gl.uniformMatrix3fv([toA, toB][i], true, matrix));
      gl.uniform4f(mixing, move.length ? smooth(0.25, 0.75, k) : k, clear, 1, isPainted ? 1 : 0);
      gl.uniform1f(seed, turn % 64);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
    },
  };
}

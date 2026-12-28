// A draft of the home page that shows a few pictures with the pixels of the screen, and not a dozen of them a second: the
// browser moves them, and lets light go over them, for every frame. README.md says what it is for and what is open.
//
// A shot is one picture, or two with the same camera, between which light goes over the machine. The scroll position says
// which shot is there and how far the camera has gone towards it. A change of shots takes its own time, so that nobody
// rests in the middle of one.
const TALL = matchMedia('(max-aspect-ratio: 17/20)').matches, FORM = TALL ? 'phone' : 'pc', ASPECT = TALL ? 0.5 : 2;
// picture, part, how it comes (fade: another place. light: the same place, and light goes over it from `o`), how long in windows and in seconds,
// `o` and `f` in shares of the picture: where the light starts, and where the camera goes to
const SHOTS = (TALL ? [
  ['see', 'see', 'fade', 0.7, 3.2, [0.62, 0.37], [0.62, 0.37]], ['enter', 'enter', 'fade', 0.8, 3.4, [0.5, 0.4], [0.5, 0.4]],
  ['route-1', 'route', 'fade', 0.75, 3.2, [0.45, 0.36], [0.5, 0.42]], ['route-2', 'route+', 'fade', 0.9, 3.8, [0.6, 0.6], [0.55, 0.55]], ['route-4', 'route+!', 'fade', 0.9, 3.6, [0.45, 0.36], [0.5, 0.42]],
  ['budget-2', 'budget', 'fade', 0.6, 2.4, [0.5, 0.6], [0.5, 0.42]], ['budget-4', 'budget', 'light', 0.6, 2.4, [0.5, 0.62], [0.5, 0.42]], ['budget-5', 'budget+!', 'fade', 0.95, 4, [0.5, 0.25], [0.5, 0.3]],
  ['tools-1', 'tools', 'fade', 0.7, 2.8, [0.5, 0.36], [0.5, 0.36]], ['tools-2', 'tools+!', 'light', 0.95, 4, [0.3, 0.26], [0.5, 0.36]], ['key-1', 'key', 'fade', 0.7, 2.8, [0.4, 0.5], [0.4, 0.45]], ['key-3', 'key+', 'fade', 0.85, 3.6, [0.1, 0.55], [0.5, 0.36]],
  ['name-2', 'name', 'fade', 0.9, 4, [0.5, 0.42], [0.5, 0.42]], ['hand', 'hand', 'fade', 0.8, 3, [0.5, 0.42], [0.5, 0.42]],
] : [
  ['see', 'see', 'fade', 0.7, 3.2, [0.70, 0.46], [0.70, 0.46]], ['enter', 'enter', 'fade', 0.8, 3.4, [0.53, 0.46], [0.53, 0.46]],
  ['route-1', 'route', 'fade', 0.75, 3.2, [0.58, 0.38], [0.62, 0.42]], ['route-2', 'route+', 'fade', 0.9, 3.8, [0.84, 0.54], [0.68, 0.52]], ['route-3', 'route+', 'fade', 0.35, 1.4, [0.58, 0.38], [0.62, 0.42]], ['route-4', 'route+!', 'light', 0.9, 3.6, [0.58, 0.38], [0.62, 0.42]],
  ['budget-1', 'budget', 'fade', 0.35, 1.5, [0.69, 0.7], [0.69, 0.42]], ['budget-2', 'budget', 'light', 0.3, 1.2, [0.69, 0.72], [0.69, 0.42]], ['budget-3', 'budget', 'light', 0.3, 1.2, [0.69, 0.66], [0.69, 0.42]], ['budget-4', 'budget', 'light', 0.45, 1.8, [0.69, 0.6], [0.69, 0.42]], ['budget-5', 'budget+!', 'fade', 0.95, 4, [0.66, 0.28], [0.66, 0.32]],
  ['tools-1', 'tools', 'fade', 0.7, 2.8, [0.66, 0.36], [0.66, 0.4]], ['tools-2', 'tools+!', 'light', 0.95, 4, [0.575, 0.2], [0.62, 0.36]], ['key-1', 'key', 'fade', 0.7, 2.8, [0.28, 0.6], [0.4, 0.5]], ['key-2', 'key', 'fade', 0.3, 1.2, [0.05, 0.75], [0.64, 0.36]], ['key-3', 'key+', 'light', 0.85, 3.6, [0.0, 0.78], [0.64, 0.36]],
  ['name-1', 'name', 'fade', 0.4, 1.6, [0.5, 0.45], [0.5, 0.45]], ['name-2', 'name', 'light', 0.9, 3.6, [0.5, 0.45], [0.5, 0.45]], ['hand', 'hand', 'fade', 0.8, 3, [0.5, 0.45], [0.5, 0.45]],
]).map(([name, part, kind, windows, seconds, o, f]) => ({ name, part: part.replace(/[+!]/g, ''), isAnswered: part.includes('+'), hasButton: part.includes('!'), kind, windows, seconds, o, f }));
const FADE = 760, LIGHT = 1050, PUSH = 0.055, DEEP = 0.011;

const canvas = document.querySelector('canvas'), gl = canvas.getContext('webgl2', { alpha: false, antialias: false, powerPreference: 'high-performance' });
const make = (type, text) => { const s = gl.createShader(type); gl.shaderSource(s, text); gl.compileShader(s); if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) throw new Error(gl.getShaderInfoLog(s)); return s; };
const program = gl.createProgram();
gl.attachShader(program, make(gl.VERTEX_SHADER, `#version 300 es
out vec2 v; void main() { v = vec2(gl_VertexID == 1 ? 2. : 0., gl_VertexID == 2 ? 2. : 0.); gl_Position = vec4(v * 2. - 1., 0., 1.); v.y = 1. - v.y; }`));
gl.attachShader(program, make(gl.FRAGMENT_SHADER, `#version 300 es
precision highp float;
in vec2 v; out vec4 color;
uniform sampler2D A, B, dA, dB; // two pictures, and how near each point of them is
uniform vec4 pA, pB;  // the middle and the size of what the window shows of each
uniform vec3 sA, sB;  // how the camera has moved to the side, and which nearness stays where it is
uniform vec4 light;   // where it starts, how far it is, and how wide its edge is
uniform float t, aspect; uniform int kind;
vec3 lin(vec3 c) { return pow(c, vec3(2.2)); }
vec2 at(vec4 p, vec3 s, sampler2D d) { vec2 u = p.xy + (v - .5) * p.zw, w = u; for (int i = 0; i < 5; i++) w = u + s.xy * (texture(d, w).r - s.z); return w; }
void main() {
  vec3 a = lin(texture(A, at(pA, sA, dA)).rgb), c = a;
  if (kind > 0) {
    vec2 w = at(pB, sB, dB); vec3 b = lin(texture(B, w).rgb);
    if (kind == 1) c = a * (1. - smoothstep(0., .8, t)) + b * smoothstep(.12, 1., t);
    else { float r = length((w - light.xy) * vec2(aspect, 1.)), e = (r - light.z) / light.w; c = mix(a, b, 1. - smoothstep(-1., 1., e)) + max(b, a) * 2.2 * exp(-e * e * 1.6) * (1. - t); }
  }
  c += (fract(sin(dot(gl_FragCoord.xy, vec2(12.9898, 78.233))) * 43758.5453) - .5) / 900.; // no bands in the dark
  color = vec4(pow(max(c, 0.), vec3(1. / 2.2)), 1.);
}`));
gl.linkProgram(program); gl.useProgram(program);
const at = Object.fromEntries(['A', 'B', 'dA', 'dB', 'pA', 'pB', 'sA', 'sB', 'light', 't', 'aspect', 'kind'].map((name) => [name, gl.getUniformLocation(program, name)]));
['A', 'B', 'dA', 'dB'].forEach((name, i) => gl.uniform1i(at[name], i)); gl.uniform1f(at.aspect, ASPECT);

// ---- The pictures: the one that is seen, one before it and two after it are on the graphics processor ----
const files = new Map(), textures = new Map(); let loaded = 0;
const bring = (name) => files.get(name) ?? files.set(name, Promise.all([fetch(`img/${FORM}-${name}.avif`).then((r) => r.blob()), name === 'see' ? null : fetch(`img/${FORM}-${name}.depth.webp`).then((r) => (r.ok ? r.blob() : null)).catch(() => null)]).then((both) => { loaded += both.reduce((s, b) => s + (b?.size ?? 0), 0); return both; })).get(name);
function upload(picture, isPicture) {
  const texture = gl.createTexture(); gl.activeTexture(gl.TEXTURE7); gl.bindTexture(gl.TEXTURE_2D, texture);
  if (picture) gl.texImage2D(gl.TEXTURE_2D, 0, isPicture ? gl.RGBA8 : gl.R8, isPicture ? gl.RGBA : gl.RED, gl.UNSIGNED_BYTE, picture); else gl.texImage2D(gl.TEXTURE_2D, 0, gl.R8, 1, 1, 0, gl.RED, gl.UNSIGNED_BYTE, new Uint8Array([128]));
  for (const [k, value] of [[gl.TEXTURE_MIN_FILTER, isPicture ? gl.LINEAR_MIPMAP_LINEAR : gl.LINEAR], [gl.TEXTURE_MAG_FILTER, gl.LINEAR], [gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE], [gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE]]) gl.texParameteri(gl.TEXTURE_2D, k, value);
  if (isPicture) gl.generateMipmap(gl.TEXTURE_2D);
  return texture;
}
async function ready(name) {
  if (textures.has(name)) return; textures.set(name, null);
  try {
    const [picture, depth] = await bring(name), [p, d] = await Promise.all([createImageBitmap(picture), depth && createImageBitmap(depth)]);
    if (!textures.has(name)) return;
    await new Promise((resolve) => { const wait = () => (going && !missing ? setTimeout(wait, 60) : resolve()); wait(); }); // Not in the middle of a change
    textures.set(name, { picture: upload(p, true), depth: upload(d, false), size: [p.width, p.height] }); p.close(); d?.close(); wake();
  } catch (error) { textures.delete(name); console.warn(name, error); }
}
function keep(i) {
  const near = new Set([i, i + 1, i - 1, i + 2, shown, next].filter((k) => k >= 0 && k < SHOTS.length).map((k) => SHOTS[k].name));
  for (const [name, t] of textures) if (!near.has(name)) { if (t) { gl.deleteTexture(t.picture); gl.deleteTexture(t.depth); } textures.delete(name); }
  for (const name of near) ready(name);
  bring(SHOTS[Math.min(i + 3, SHOTS.length - 1)].name);
}

// ---- The way ----
const starts = SHOTS.reduce((all, shot) => [...all, all.at(-1) + shot.windows], [0]), LENGTH = starts.at(-1);
document.getElementById('way').style.height = `${(LENGTH - 0.35 + 1) * 100}svh`;
const H = () => document.getElementById('way').offsetHeight / (LENGTH - 0.35 + 1);
let shown = 0, next = -1, t = 0, soft = 0, last = 0, going = 0, missing = false, since = 0, run = null; const parts = [...document.querySelectorAll('.part')];
const place = () => scrollY / H(), shotAt = (x) => Math.min(SHOTS.length - 1, Math.max(0, starts.findLastIndex((s) => x >= s - 0.12)));
function say(i) {
  const shot = SHOTS[i];
  for (const part of parts) {
    const isOn = part.dataset.part === shot.part; part.classList.toggle('on', isOn);
    for (const line of part.children) line.classList.toggle('on', isOn && (line.matches('.pill') ? shot.hasButton : line.matches('.answer') ? shot.isAnswered : true));
  }
  document.getElementById('shade').style.opacity = shot.part === 'hand' ? 0.35 : 1;
}
const ease = (x) => 1 - (1 - x) ** 3, both = (x) => (x < 0.5 ? 2 * x * x : 1 - 2 * (1 - x) ** 2);
/** What the window shows of a picture, when the reader is `p` through its part. `far` is how much farther away it comes from. */
function look(shot, p, far) {
  const W = innerWidth / canvas.clientHeight, zoom = 1 + PUSH * (0.15 + 0.85 * p) - far, w = Math.min(1, W / ASPECT), h = Math.min(1, ASPECT / W), [x, y] = shot.f;
  const middle = [Math.min(1 - w / 2, Math.max(w / 2, TALL || shot.part === 'name' || shot.part === 'hand' ? x : x - 0.20 * w)), TALL ? y + (shot.part === 'hand' ? 0.19 : shot.part === 'see' ? 0.04 : 0.075) * h : Math.min(1 - h / 2, Math.max(h / 2, y))], z = Math.max(1, zoom);
  return [x - (x - middle[0]) / z, y - (y - middle[1]) / z, w / z, h / z];
}
function draw(now) {
  const i = shown, a = textures.get(SHOTS[i].name); if (!a) return false;
  const through = (k) => Math.min(1.15, Math.max(0, (soft - starts[k] + 0.12) / SHOTS[k].windows)), side = (k) => [DEEP * (through(k) - 0.5) * (TALL ? 1.4 : 1), DEEP * 0.25 * (through(k) - 0.5), 0.5];
  const bind = (unit, x) => { gl.activeTexture(gl.TEXTURE0 + unit); gl.bindTexture(gl.TEXTURE_2D, x); };
  const b = next >= 0 && textures.get(SHOTS[next].name), isFade = next >= 0 && !(SHOTS[next].kind === 'light' && next === i + 1), e = isFade ? ease(t) : both(t);
  bind(0, a.picture); bind(2, a.depth); gl.uniform4fv(at.pA, look(SHOTS[i], through(i), b && isFade ? -0.05 * e : 0)); gl.uniform3fv(at.sA, side(i));
  gl.uniform1i(at.kind, b ? (isFade ? 1 : 2) : 0);
  if (b) {
    bind(1, b.picture); bind(3, b.depth); gl.uniform4fv(at.pB, look(SHOTS[next], isFade ? through(next) : through(i), isFade ? -0.06 * (1 - e) : 0)); gl.uniform3fv(at.sB, isFade ? side(next) : side(i));
    gl.uniform1f(at.t, isFade ? t : t); gl.uniform4f(at.light, ...SHOTS[next].o, -0.25 + 2.6 * both(t), 0.24);
  }
  gl.drawArrays(gl.TRIANGLES, 0, 3); return true;
}
const gaps = []; let frame = 0, noted = 0;
function tick(now) {
  frame = 0; const dt = Math.min(50, now - last || 16); if (last && now - last < 200) gaps.push(now - last); if (gaps.length > 240) gaps.shift(); last = now;
  if (run) { run.at = Math.min(1e9, run.at + dt / 1000); let s = run.at, k = 0; while (k < SHOTS.length - 1 && s > SHOTS[k].seconds) s -= SHOTS[k++].seconds; const y = Math.min(LENGTH - 0.35, starts[k] - (k ? 0.12 : 0) + SHOTS[k].windows * Math.min(1, s / SHOTS[k].seconds)); scrollTo({ top: y * H(), behavior: 'instant' }); if (k === SHOTS.length - 1 && s > SHOTS[k].seconds) stop(); }
  const goal = place(); soft += (goal - soft) * (1 - Math.exp(-dt / 110)); if (Math.abs(goal - soft) < 0.0004) soft = goal;
  const want = shotAt(goal);
  if (next < 0 && want !== shown) { next = Math.abs(want - shown) > 1 ? want : want; t = 0; going = 1; say(next); keep(next); }
  missing = next >= 0 && !textures.get(SHOTS[next].name);
  if (next >= 0 && !missing) {
    const kind = SHOTS[next].kind === 'light' && next === shown + 1 ? LIGHT : FADE; t += (dt / kind) * (want === next ? 1 : 3);
    if (t >= 1) { shown = next; next = -1; t = 0; going = 0; keep(shown); }
  }
  draw(now);
  if (now - noted > 500) { noted = now; const n = gaps.length, sum = gaps.reduce((a, b) => a + b, 0); document.getElementById('note').textContent = `下描き 毎秒${Math.round(1000 * n / sum || 0)}コマ 最長${Math.round(Math.max(0, ...gaps))}ms 読んだ量${(loaded / 1e6).toFixed(1)}MB 絵${textures.get(SHOTS[shown].name)?.size?.[0] ?? '-'} 画面${canvas.width}`; }
  if (run || next >= 0 || soft !== goal) wake(); else last = 0;
}
function wake() { frame ||= requestAnimationFrame(tick); }
function fit() { const k = Math.min(devicePixelRatio, 3); canvas.width = Math.round(canvas.clientWidth * k); canvas.height = Math.round(canvas.clientHeight * k); gl.viewport(0, 0, canvas.width, canvas.height); wake(); }
function stop() { run = null; document.getElementById('run').textContent = '▶'; }
document.getElementById('run').onclick = () => { if (run) return stop(); let y = place(), k = shotAt(y), s = SHOTS.slice(0, k).reduce((a, b) => a + b.seconds, 0); if (k === SHOTS.length - 1) { scrollTo(0, 0); s = 0; } run = { at: s }; document.getElementById('run').textContent = '❚❚'; wake(); };
document.getElementById('top').onclick = () => { stop(); scrollTo({ top: 0, behavior: 'instant' }); };
for (const type of ['wheel', 'touchstart', 'keydown']) addEventListener(type, () => run && stop(), { passive: true });
addEventListener('scroll', wake, { passive: true }); addEventListener('resize', fit);
shown = shotAt(place()); soft = place(); say(shown); keep(shown); fit(); window.way = { get state() { return { shown: SHOTS[shown].name, next: next < 0 ? null : SHOTS[next].name, t, longest: Math.max(0, ...gaps), n: gaps.length }; }, gaps, SHOTS, starts, H };

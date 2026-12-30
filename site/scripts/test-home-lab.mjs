// The lab's units, comparison arithmetic and shader marking, without a browser.
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { options, replacement, difference, instrument } from './home-lab.mjs';
import { minifyGlsl } from './lib/glsl.mjs';

assert.equal(options(['--help']).help, true);
assert.equal(options(['seconds', '--held', '40']).held, 40);
assert.equal(options(['pace', '--screen']).rate, null);
assert.deepEqual(options(['same', '--dist', 'before/dist', '--other', 'after/dist', '--out', 'shots', '--window', '1512x860@2', '--at', '65.4:0.02']).at, [[65.4, 0.02]]);
assert.deepEqual(options(['seconds']).view, { viewport: { width: 402, height: 690 }, deviceScaleFactor: 3, isMobile: true, hasTouch: true });
for (const args of [[], ['same'], ['seconds', '--held', '-1'], ['pace', '--free', '--screen'], ['pace', '--rate', '0'], ['cost', '--at', '121:0'], ['cost', '--at', '5:'], ['seconds', '--window', '0x690@3'], ['files', 'file:///index.html'], ['files', 'https://example.com', '--line', '100:-1'], ['seconds', '--without', 'a=x=>y'], ['where'], ['cost', '--without', 'base=x=>y']]) assert.throws(() => options(args), args.join(' '));
assert.deepEqual(replacement('x=a=>;;b=>(c)'), { name: 'x', cuts: [['a', ''], ['b', '(c)']] });
assert.throws(() => replacement('x=[=>y'));
assert.throws(() => replacement('x=a=>b;;'));

const pixels = (width, height, value = 0) => new Uint8ClampedArray(width * height * 4).fill(value);
const a = pixels(65, 5), b = a.slice();
let got = difference({ a, b, width: 65, height: 5 });
assert.equal(got.db, 'Infinity'); assert.equal(got.changed, 0);
// The last column is a partial tile. Its difference must not be lost or diluted.
for (let y = 0; y < 5; y++) for (let c = 0; c < 3; c++) b[(y * 65 + 64) * 4 + c] = 255;
got = difference({ a, b, width: 65, height: 5 });
assert.ok(Math.abs(got.db - 10 * Math.log10(65)) < 1e-10);
assert.equal(got.mean, 255 / 65); assert.equal(got.changed, 1 / 65); assert.equal(got.above8, 1 / 65);
assert.deepEqual(got.worst, { x: 64, y: 0, mean: 255 });
const black = pixels(1, 1), white = pixels(1, 1, 255);
assert.equal(difference({ a: black, b: white, width: 1, height: 1 }).db, 0);
assert.throws(() => difference({ a, b: black, width: 65, height: 5 }));

// Test the actual browser hook on built GLSL. The early return must reach the
// wrapper, and $1 in a replacement must keep JavaScript's replacement meaning.
class GL {
  FRAGMENT_SHADER = 1;
  SHADER_TYPE = 2;
  getShaderParameter() { return this.FRAGMENT_SHADER; }
  shaderSource(shader, source) { this.source = source; }
}
const context = vm.createContext({ WebGL2RenderingContext: GL, performance: { now: () => 0 }, addEventListener() {}, window: { requestAnimationFrame() {} } });
const marker = replacement('edge=bright<=0.0\\)\\{=>bright<=0.0){labMark=true;');
vm.runInContext(`(${instrument.toString()})(${JSON.stringify({ cuts: marker.cuts, mark: true })})`, context);
const gl = new GL();
const [source] = minifyGlsl(['#version 300 es\nprecision highp float; out vec4 color; uniform float uMix; void main() { float bright = uMix; if (bright <= 0.0) { color = vec4(0.0); return; } color = vec4(1.0); }']);
gl.shaderSource({}, source);
assert.equal(context.window.lab.hits[0], 1);
assert.match(gl.source, /bool labMark=false/);
assert.match(gl.source, /void labOriginal\(\)/);
assert.match(gl.source, /labMark=true;color=vec4\(0.0\);return;/);
assert.match(gl.source, /void main\(\)\{labOriginal\(\);color=labMark/);
assert.throws(() => gl.shaderSource({}, source.replaceAll('uMix', 'anotherUniform')), /final picture/);
gl.shaderSource({}, '#version 300 es\nprecision highp float; out vec4 color; uniform float uSeed; uniform sampler2D uColorA; void main(){color=vec4(1.0);}');
assert.match(gl.source, /labOriginal\(\);color=vec4\(0.0,0.0,0.0,1.0\)/, 'unmarked gaps cannot contribute magenta');
// A fresh prototype keeps this check separate from the marked shader hook.
class PlainGL { shaderSource(shader, source) { this.source = source; } }
const plain = vm.createContext({ WebGL2RenderingContext: PlainGL, performance: { now: () => 0 }, addEventListener() {}, window: { requestAnimationFrame() {} } });
vm.runInContext(`(${instrument.toString()})(${JSON.stringify({ cuts: [['(uCount)>0', '$1<0']], mark: false })})`, plain);
const original = new PlainGL(); original.shaderSource({}, 'uCount>0 || uCount>0');
assert.equal(original.source, 'uCount<0 || uCount<0'); assert.equal(plain.window.lab.hits[0], 2);
console.log('home lab arguments, pixel differences and marked shader: PASS');

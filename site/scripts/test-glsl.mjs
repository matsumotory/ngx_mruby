// The minifier of the shaders (lib/glsl.mjs): it takes away comments and
// whitespace and nothing else. Small examples say what comes out, a second
// reader of GLSL finds the same tokens in what went in and what came out,
// and a build with the plugin shows that only marked strings change.
//
//   node scripts/test-glsl.mjs
//
// It also reads the modules of src/home-page/: a shader without the mark
// fails here, and so does one that the minifier refuses.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';
import glsl, { markedShaders, minifyGlsl, minifyShaders, unmarkedShaders } from './lib/glsl.mjs';

const site = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
// The Vite that builds the site is a dependency of Astro, not of this
// package: it is found from there.
const { build, parseAst } = await import(pathToFileURL(createRequire(createRequire(import.meta.url).resolve('astro/package.json')).resolve('vite')));

const one = (text) => minifyGlsl([text])[0];

// What goes in, and what comes out
for (const [text, want] of [
  // Whitespace goes where two tokens cannot grow together.
  ['float x = 1.0 ;', 'float x=1.0;'],
  ['void main() {\n  gl_Position = view * vec4(p, 1.0);\n}', 'void main(){gl_Position=view*vec4(p,1.0);}'],
  ['return .5 ;', 'return .5;'],
  ['if (a) b = c; else if (d) discard;', 'if(a)b=c;else if(d)discard;'],
  // It stays, as one space, where they can.
  ['a -   -b', 'a- -b'],
  ['a + +b', 'a+ +b'],
  ['a - --b', 'a- --b'],
  ['a < = b', 'a< =b'],
  ['x = -y * -z', 'x=-y*-z'],
  // Comments count as one space.
  ['int/**/x', 'int x'],
  ['a /* one\n two */ + b // three\n;', 'a+b;'],
  ['a / /* half */ b', 'a/b'],
  ['a /* / */ * b', 'a*b'],
  ['x; // it\'s "a note", 日本語 { ( #\ny;', 'x;y;'],
  // Lines that start with # keep their spaces and their ends.
  ['#version 300 es\nprecision highp float;\n', '#version 300 es\nprecision highp float;\n'],
  ['\n  #define F(x)   (x) // note\n  #define G (x)\n\n  float y;', '\n#define F(x) (x)\n#define G (x)\nfloat y;'],
  ['a;\n#if X > 1 /* a\n note */ && Y\nb;\n#endif\nc;', 'a;\n#if X > 1 && Y\nb;\n#endif\nc;'],
  // The two ends keep one character of their whitespace.
  ['\n   uniform mat4 m;\n\n', '\nuniform mat4 m;\n'],
  [' a ', ' a '],
  ['', ''],
  [' \t ', ' '],
  ['/* only a note */', ' '],
]) assert.equal(one(text), want, JSON.stringify(text));

// Beside an expression, whitespace stays: nobody knows what it puts in.
for (const [pieces, want] of [
  [['a - ', ' - b'], ['a- ', ' -b']],
  [['vec3(', ', ', ')'], ['vec3(', ', ', ')']],
  [['float ', '\n  = ', ';\n'], ['float ', '\n= ', ';\n']],
  // A directive goes on after its expression, to the end of its line.
  [['#define N ', '   \n  int a = N ;'], ['#define N ', '\nint a=N;']],
  [['#define N ', ' + 1 // one more\nint a;'], ['#define N ', ' + 1\nint a;']],
  // An expression can be a line of its own.
  [['a;\n', '\n#define X 1\n'], ['a;\n', '\n#define X 1\n']],
]) assert.deepEqual(minifyGlsl(pieces), want, JSON.stringify(pieces));

// A text that would change by mistake is refused.
for (const [pieces, message] of [
  [['a; // to ', ' here\n'], /a comment of a shader that goes on/],
  [['a; // the end'], /a comment of a shader that goes on/],
  [['a /* ', ' */ b'], /a comment of a shader without an end/],
  [['a /* b'], /a comment of a shader without an end/],
  [['#define A \\\n 1\n'], /a backslash in a shader/],
  [['float 値 = 1.0;'], /a character that a shader cannot have/],
  [['a; #define B 1\n'], /a # that is not the first of its line/],
]) assert.throws(() => minifyGlsl(pieces), message, JSON.stringify(pieces));

// The second reader: the tokens of a shader by the rules of the language,
// written without a look at lib/glsl.mjs. Directives are one token a line.
function tokens(text) {
  const plain = text.replace(/\/\/.*|\/\*[^]*?\*\//g, ' ');
  return plain.split('\n').flatMap((line) => (/^\s*#/.test(line) ? [line.trim().replace(/\s+/g, ' ')]
    : line.match(/0[xX][\da-fA-F]+[uU]?|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?(?:lf|LF|[uUfF])?|[A-Za-z_]\w*|<<=|>>=|\+\+|--|<<|>>|&&|\|\||\^\^|[-+*/%<>=!&|^]=|\S/g) ?? []));
}
assert.deepEqual(tokens('a- -b+=.5e-3f;\n # define  A 1\nx<<=2;'), ['a', '-', '-', 'b', '+=', '.5e-3f', ';', '# define A 1', 'x', '<<=', '2', ';']);
const same = (before, after, where) => assert.deepEqual(tokens(after), tokens(before), where);

const SAMPLE = `
  // The light of one lamp, in the room of the picture
  #define STEPS 4
  uniform vec3 uEye;   /* where the reader stands */
  in vec3 P; out vec4 o;
  float hash(vec2 p) { return fract(sin(dot(p, vec2(12.9898, 78.233))) * 43758.5453); }
  void main() {
    vec3 c = vec3(0.0), d = normalize(uEye - P);
    for (int i = 0; i < STEPS; i++) {
      float k = float(i) / float(STEPS) - - 0.5;   // twice the sign
      c += k > .5 && k <= 1. ? d * -k : d / 2.0;
    }
    o = vec4(c * 1e-2, 1.0) ; if (o.a == 0.0) discard;
  }
`;
same(SAMPLE, one(SAMPLE), 'the sample');
assert.ok(one(SAMPLE).length < SAMPLE.length * 0.75);
// A change of a token is found.
assert.throws(() => same(SAMPLE, one(SAMPLE).replace('- -', '--'), 'planted'), /planted/);

// Only a string with the mark changes, wherever it stands, with characters
// of every width before it.
const MODULE = `// 日本語の注釈と \`引用\` 🎨
const N = 3, plain = \`a   b // c\`, quoted = "/* glsl */";
export const part = /* glsl */ \`float   f(float x) { return x * \${N.toFixed(1)} ; } // 数\n\`;
export const inner = /*glsl*/\`a \${N > 2 ? /* glsl */\`b  =  c ;\` : \`d   e\`} f\`;
export const text = plain + quoted;
`;
const small = `// 日本語の注釈と \`引用\` 🎨
const N = 3, plain = \`a   b // c\`, quoted = "/* glsl */";
export const part = /* glsl */ \`float f(float x){return x* \${N.toFixed(1)} ;}\n\`;
export const inner = /*glsl*/\`a \${N > 2 ? /* glsl */\`b=c;\` : \`d   e\`} f\`;
export const text = plain + quoted;
`;
assert.equal(minifyShaders(MODULE, parseAst(MODULE)), small);
assert.equal(markedShaders(MODULE, parseAst(MODULE)).length, 3);
assert.throws(() => minifyShaders('\n\nx = /* glsl */`a \\n b`;', parseAst('\n\nx = /* glsl */`a \\n b`;')), /the shader in line 3: a backslash/);

// A shader without the mark is found, in a template and in quotes.
const missing = (code) => unmarkedShaders(code, parseAst(code)).map((e) => e.line);
assert.deepEqual(missing('const a = 1;\nconst v = `void main() { gl_Position = p; }`;'), [2]);
assert.deepEqual(missing("const f = 'uniform sampler2D t;in vec2 q;';"), [1]);
assert.deepEqual(missing('const v = /* glsl */`void main() {}`, words = "a vector of the main thing", id = `#home-${1}`;'), []);

// The plugin, in a build
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'glsl-'));
try {
  const root = path.join(dir, 'src/home-page');
  fs.mkdirSync(root, { recursive: true });
  fs.writeFileSync(path.join(root, 'a.js'), MODULE);
  fs.writeFileSync(path.join(dir, 'src/b.js'), MODULE);
  const run = async (file, plugins) => {
    const outDir = path.join(dir, 'out');
    await build({ root: dir, logLevel: 'silent', configFile: false, plugins, build: { outDir, emptyOutDir: true, minify: true, lib: { entry: path.join(dir, file), formats: ['es'], fileName: () => 'out.mjs' } } });
    const built = path.join(outDir, `${Math.random()}.mjs`);
    fs.renameSync(path.join(outDir, 'out.mjs'), built);
    return { ...await import(pathToFileURL(built)) };
  };
  const [without, with_, elsewhere] = [await run('src/home-page/a.js', []), await run('src/home-page/a.js', [glsl()]), await run('src/b.js', [glsl()])];
  assert.equal(without.part, 'float   f(float x) { return x * 3.0 ; } // 数\n');
  assert.equal(with_.part, 'float f(float x){return x* 3.0 ;}\n');
  same(without.part, with_.part, 'the module in a build');
  assert.equal(with_.inner, 'a b=c; f');
  assert.equal(with_.text, 'a   b // c/* glsl */');
  assert.deepEqual(elsewhere, without, 'a module outside src/home-page/ changed');
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}

// The shaders of the site
const problems = [];
let files = 0;
let shaders = 0;
let before = 0;
let after = 0;
for (const name of fs.readdirSync(path.join(site, 'src/home-page'), { recursive: true }).filter((f) => f.endsWith('.js')).sort()) {
  const code = fs.readFileSync(path.join(site, 'src/home-page', name), 'utf8');
  const tree = parseAst(code);
  files++;
  for (const { line, text } of unmarkedShaders(code, tree)) problems.push(`src/home-page/${name}:${line}: a shader without the mark /* glsl */ before it, so the build keeps its comments: ${text}`);
  for (const shader of markedShaders(code, tree)) {
    const pieces = shader.quasis.map((q) => q.value.raw);
    shaders++;
    try {
      const made = minifyGlsl(pieces);
      // 0.0 in the place of an expression, on both sides
      same(pieces.join(' 0.0 '), made.join(' 0.0 '), `src/home-page/${name}: a shader has other tokens after the minifier`);
      before += pieces.join('').length;
      after += made.join('').length;
    } catch (error) {
      problems.push(`src/home-page/${name}: ${error.message.split('\n')[0]}`);
    }
  }
}
for (const problem of problems) console.log(problem);
if (problems.length) process.exit(1);
console.log(`test-glsl: examples, refusals, tokens and a build pass; ${shaders} shader(s) in ${files} modules of src/home-page/${shaders ? `, ${before} to ${after} characters` : ''}`);

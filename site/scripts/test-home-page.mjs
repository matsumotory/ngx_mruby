// The programs of the home page, as far as they can be tested without a
// browser: the plan of the second act, the places on the photographs that
// come from the camera of the engine, and the words in their lines.
//
//   node scripts/test-home-page.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import postcss from 'postcss';
import { makePlan } from '../src/home-page/descent/plan.js';
import { STONE, aim, compose, engineAt, viewMatrix } from '../src/home-page/engine/camera.js';
import { FLOOR, OUTLET, RUBY as GEM, intakePoint } from '../src/home-page/engine/engine.js';
import { M4 } from '../src/home-page/engine/mesh.js';
import { CUES } from '../src/home-page/inside/cues.js';
import { COMMAND, HOME, RUBY, plain } from '../src/home-page/text.mjs';
import { commandLine, headingLine, phrases, prompt, rubyLine, titleLine } from '../src/home-page/typeset.mjs';

const near = (got, want, most, what) => assert.ok(Math.abs(got - want) <= most, `${what}: ${got}, not ${want}`);
const styles = postcss.parse(fs.readFileSync(new URL('../src/home-page/home.css', import.meta.url), 'utf8'));
const mediaOf = (rule) => (rule.parent.type === 'atrule' ? rule.parent.params : '');
/** The last value of a property in the rules with this selector, outside a media query or in this one */
function styleOf(selector, property, media = '') {
  let value;
  styles.walkRules((rule) => {
    if (rule.selector !== selector || !['', media].includes(mediaOf(rule))) return;
    rule.walkDecls(property, (declaration) => { value = declaration.value; });
  });
  assert.ok(value, `home.css has no ${property} for ${selector} ${media}`);
  return value;
}

// ---- The plan of the second act ----
for (const [layout, media] of [['wide', '(min-width: 53.75em)'], ['tall', '']]) {
  const plan = makePlan(CUES, layout), at = (what) => `${layout}, ${what}`;
  // The styles have the length before the program is there. Another one would move the reader.
  near(plan.length, Number(styleOf(':root[data-home]', '--decide', media)), 1e-3, at('--decide in home.css'));
  assert.deepEqual([plan.timeAt(0), plan.timeAt(1)], [0, 1], at('the way starts at 0 and ends at 1'));
  let time = 0, seen = [];
  for (let i = 0; i <= 2000; i++) {
    const share = i / 2000, p = plan.timeAt(share), words = plan.words(p);
    assert.ok(p >= time, at(`the time goes back at ${share}`));
    assert.ok(words.filter((value) => value > 0).length <= 1, at(`the words of two scenes are there at ${p}`));
    const scene = plan.sceneAt(p);
    words.forEach((value, k) => { if (k !== scene) assert.ok(value === 0, at(`words of scene ${k + 1} in scene ${scene + 1}`)); });
    if (seen.at(-1) !== scene) seen.push(scene);
    time = p;
  }
  assert.deepEqual(seen, [0, 1, 2], at('the scenes come one after the other'));
  plan.hold.forEach((p, scene) => {
    near(plan.timeAt(plan.shareAt(p)), p, 1e-9, at(`the place of the picture of scene ${scene + 1}`));
    assert.equal(plan.sceneAt(p), scene);
    assert.equal(plan.words(p)[scene], 1, at(`the words of scene ${scene + 1} are whole in its picture`));
    assert.equal(plan.refused(scene, p), 1, at(`scene ${scene + 1} has refused a request in its picture`));
    // The line of Ruby is bright when the ruby decides, and only then.
    const [first, last] = [CUES.decide[scene][0][0], CUES.decide[scene].at(-1)[0]];
    assert.ok(plan.decides(scene, first) > 0.99 && plan.decides(scene, last) > 0.99, at(`the Ruby of scene ${scene + 1} at its decisions`));
    assert.equal(plan.refused(scene, first - 1e-6), 0, at(`scene ${scene + 1} refuses before its first decision`));
  });
}

// ---- The places on the photographs ----
// descent/path.js imports the page itself, so its numbers are read as text.
const source = fs.readFileSync(new URL('../src/home-page/descent/path.js', import.meta.url), 'utf8');
const PHOTOGRAPHS = new Function(`return ${/PHOTOGRAPHS = (\{[\s\S]*?\n\})/.exec(source)[1]}`)();
const TALL = '(max-aspect-ratio: 4/5)', LOW = '[data-low] ';
for (const [name, media, before] of [['wide', '', ''], ['tall', TALL, ''], ['low', '', LOW]]) {
  const { width, height, composed, point, ruby } = PHOTOGRAPHS[name], { view } = compose(...composed), at = (what) => `${name}: ${what}`;
  const cut = (composed[0] - width) * (name === 'low' ? 446 / 720 : 0); // what the low one leaves out at the left
  const stone = engineAt(view, 0, ...composed, STONE);
  [stone.x - cut, stone.y, stone.scale * GEM.radius].forEach((value, i) => near(ruby[i], value, 0.01, at(`number ${i + 1} of the ruby in descent/path.js`)));
  const matrix = viewMatrix(aim(view, 0, ...composed));
  const placeOf = (p) => {
    const [x, y] = M4.point(matrix, p), w = matrix[3] * p[0] + matrix[7] * p[1] + matrix[11] * p[2] + matrix[15];
    return [((x / w + 1) / 2 * composed[0] - cut) / width * 100, (1 - y / w) / 2 * height / height * 100];
  };
  const compare = (selector, properties, p, what) => properties.forEach((property, i) => {
    near(parseFloat(styleOf(selector, property, media)), placeOf(p)[i], 0.1, at(`${property} of ${selector} in home.css, ${what}`));
  });
  near(point[0] * 100, placeOf(OUTLET)[0], 0.02, at('the line of the red light'));
  for (let k = 0; k < 4; k++) {
    compare(`${before}.photo .n${k}`, ['--x', '--y'], intakePoint(k, 0.30), `where a request goes in at inlet ${k + 1}`);
    compare(`${before}.photo .n${k}`, ['--mouth-x', '--mouth-y'], intakePoint(k, 0.26), `the mouth of inlet ${k + 1}`);
  }
  const lamp = (part) => `${before}[data-paint] .photo .${part}`;
  for (const [part, p, what] of [['spark', OUTLET, 'where the red light comes out'], ['spot', [OUTLET[0], FLOOR, OUTLET[2]], 'where it reaches the floor']]) {
    const top = parseFloat(styleOf(lamp(part), name === 'wide' ? 'inset' : 'top', media));
    near(top, placeOf(p)[1], 0.1, at(`the ${part} in home.css, ${what}`));
  }
}

// ---- The words ----
// Typesetting adds elements for the lines, and changes no word.
const text = (html) => html.replace(/<[^>]*>/g, '').replaceAll('&lt;', '<').replaceAll('&quot;', '"').replaceAll('&#39;', "'").replaceAll('&gt;', '>').replaceAll('&amp;', '&');
for (const lang of ['en', 'ja']) {
  const { title, scenes, copy, prompt: words } = HOME[lang];
  for (const line of title) {
    const html = titleLine(line, lang);
    assert.equal(text(html), plain(line));
    assert.equal(html.match(/class="phrase/g).length, 1, 'one line of the title is one phrase');
  }
  for (const line of Object.values(scenes).flat()) assert.equal(text(headingLine(line)), plain(line));
  assert.equal(text(phrases(copy)), plain(copy));
  assert.equal(text(prompt(words)), plain(words));
}
for (const line of Object.values(RUBY).flatMap(({ lines }) => lines)) assert.equal(text(rubyLine(line)), plain(line));
for (const line of COMMAND) assert.equal(text(commandLine(line)), line);

console.log('test-home-page: ok; the plan in two layouts, the places on three photographs, and the words of both languages');

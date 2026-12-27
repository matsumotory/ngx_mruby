// The programs of the home page, as far as they can be tested without a
// browser: the two timetables of the film, what stands on the page at each
// moment, the places on the photographs that come from the camera of the
// engine, the words in their lines, and which file of a picture a window takes.
//
//   node scripts/test-home-page.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';
import postcss from 'postcss';
import { FLOOR, OUTLET, intakePoint } from '../art/engine/model/engine.js';
import { SCHEMES as PAINTS } from '../art/engine/model/paint.js';
import { ASKS, OWN, OWN_LINE, SCENE_ASKS, askText, ownText } from '../src/home-page/asks.mjs';
import { clamp, mix, smooth, through } from '../src/home-page/film/curve.js';
import { ANSWER, END, LIT, PICTURE, SECONDS, WINDOWS, WORDS, askAt, barAt, frameOf, heldAt, play, scroll } from '../src/home-page/film/plan.js';
import { SCHEMES } from '../src/home-page/film/schemes.mjs';
import { HOME, RUBY } from '../src/home-page/text.mjs';
import { askLines, largeLine } from '../src/home-page/typeset.mjs';
import { PHOTOGRAPHS } from './lib/home-photograph.mjs';

const site = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..'), LANGS = ['en', 'ja'];
const read = (name) => fs.readFileSync(path.join(site, name), 'utf8');
const near = (got, want, most, what) => assert.ok(Math.abs(got - want) <= most, `${what}: ${got}, not ${want}`);
/** Numbers from a to b, both included */
const steps = (a, b, count) => Array.from({ length: count + 1 }, (_, i) => a + ((b - a) * i) / count);
/** A constant of a module that needs a browser, from its text */
const constantOf = (name, file) => {
  const found = new RegExp(`\\b${name} = [^;]+;`).exec(read(file));
  assert.ok(found, `${file} has no ${name}`);
  return new Function(`const ${found[0]} return ${name};`)();
};

// ---- Curves ----
assert.deepEqual([clamp(-1), clamp(0.3), clamp(7), clamp(7, 0, 5)], [0, 0.3, 1, 5]);
assert.deepEqual([mix(2, 4, 0), mix(2, 4, 0.5), mix(2, 4, 1)], [2, 3, 4]);
assert.deepEqual([smooth(1, 3, 0), smooth(1, 3, 2), smooth(1, 3, 9)], [0, 0.5, 1]);
{
  // A step between two flat parts, where a curve that is only smooth would swing over
  const points = [[0, 0], [1, 0.01], [1.2, 5], [2, 5.02], [4, 9]], curve = through(points);
  for (const [x, y] of points) near(curve.at(x), y, 1e-12, `the curve at ${x}`);
  assert.deepEqual([curve.at(-3), curve.at(99), curve.first, curve.last], [0, 9, points[0], points.at(-1)], 'beyond its ends the curve stays');
  let before = -Infinity;
  for (const x of steps(0, 4, 4000)) {
    const y = curve.at(x), i = points.findLastIndex(([from]) => from <= x), next = points[Math.min(i + 1, points.length - 1)];
    assert.ok(y >= before - 1e-12 && y >= points[i][1] - 1e-12 && y <= next[1] + 1e-12, `the curve turns back or swings over at ${x}`);
    near(curve.at(curve.inverse(y)), y, 1e-6, `the way back from ${y}`);
    before = y;
  }
}

// ---- The two timetables ----
for (const [name, table, length] of [['the scroll position', scroll, WINDOWS], ['the play button', play, SECONDS]]) {
  assert.deepEqual([table.first, table.last], [[0, 0], [length, END]], `the timetable of ${name} goes from the first picture to the last one`);
  let before = -1;
  for (const x of steps(0, length, 20_000)) {
    const time = table.at(x);
    assert.ok(time > before, `the film stands still or goes back at ${x.toFixed(2)} in the timetable of ${name}`);
    before = time;
  }
  for (const time of steps(0, END, 480)) near(table.at(table.inverse(time)), time, 1e-6, `${name}: back to the time ${time}`);
}
// "Watch in a minute", says the button.
assert.ok(SECONDS >= 50 && SECONDS <= 65, `the film takes ${SECONDS} seconds, not about a minute`);
assert.ok(ANSWER > END, 'the ruby answers after the end of the way');

// ---- What stands on the page at each moment ----
const NAMES = ['see', ...Object.keys(HOME.en.scenes), 'hand'];
assert.deepEqual(Object.keys(WORDS), NAMES, 'the words of the film are those of the parts of the page, in their order');
assert.deepEqual(Object.keys(LIT), SCENE_ASKS, 'every heading of a scene has a second line that is lit');
assert.deepEqual(SCENE_ASKS, Object.keys(HOME.en.scenes));
/** The words of a part come and go once or more: [comes, is there, goes, is gone] of each time */
const visits = (name) => Array.from({ length: WORDS[name].length / 4 }, (_, i) => WORDS[name].slice(4 * i, 4 * i + 4));
/** Whether the words are whole from one time to another */
const isWhole = (name, from, to = from) => visits(name).some(([, isThere, goes]) => isThere <= from && from <= to && to <= goes);
let gone = -Infinity;
for (const name of NAMES) {
  assert.equal(WORDS[name].length % 4, 0, `the times of ${name}`);
  for (const [comes, isThere, goes, isGone] of visits(name)) {
    assert.ok(gone <= comes, `the words of ${name} come before what was there has gone`);
    assert.ok(comes < isThere && isThere <= goes && goes < isGone, `the words of ${name} go before they have come`);
    gone = isGone;
  }
  if (LIT[name]) assert.ok(isWhole(name, ...LIT[name]) && LIT[name][0] < LIT[name][1], `the second line of ${name} is lit from ${LIT[name].join(' to ')}, not while the whole heading is there`);
}
assert.ok(WORDS.see[1] <= 0 && WORDS.see[2] >= 0, 'the title is there at the start');
assert.ok(WORDS.hand[1] <= END && WORDS.hand[2] > ANSWER, 'the words at the end stay');
// The ask of the header fits what one reads, and it is one of the asks in both languages.
for (const time of steps(0, ANSWER, 5000)) {
  const ask = askAt(time), part = NAMES.find((name) => time >= WORDS[name][0] && time <= WORDS[name].at(-1));
  assert.ok(ask === 'chosen' || LANGS.every((lang) => ASKS[lang][ask]), `there is no ask ${ask}, which the header offers at ${time}`);
  if (SCENE_ASKS.includes(part)) assert.equal(ask, part, `the header offers the ask ${ask} at ${time.toFixed(1)}, beside the heading of ${part}`);
}
assert.deepEqual([askAt(0), askAt(END)], ['docker', 'chosen'], 'the header offers the trial at the start, and at the end what the reader has chosen');
// A window that changes between the two forms of the page keeps the part that the reader sees (page.js).
{
  const [times, from] = ['TIMES', 'FROM'].map((name) => constantOf(name, 'src/home-page/page.js'));
  assert.deepEqual([times.length, from.length], [NAMES.length, NAMES.length], 'page.js knows the times of each part');
  NAMES.forEach((name, i) => {
    assert.ok(isWhole(name, times[i]), `page.js goes to ${times[i]} for ${name}, where its words are not whole`);
    if (i) assert.ok(from[i] >= WORDS[NAMES[i - 1]].at(-1) && from[i] <= WORDS[name][0], `for page.js, ${name} starts at ${from[i]}, not between the words of ${NAMES[i - 1]} and its own`);
  });
}
// Before and after of each scene, for the page of parts (art/film/make.mjs): its heading is whole in both, and its
// second line is lit in the second one only.
{
  const panels = constantOf('PANELS', 'art/film/make.mjs');
  assert.deepEqual(Object.keys(panels), [...SCENE_ASKS.flatMap((name) => [`${name}-a`, `${name}-b`]), 'hand']);
  for (const name of SCENE_ASKS) {
    const [before, after] = [panels[`${name}-a`], panels[`${name}-b`]], [from, to] = LIT[name];
    assert.ok(isWhole(name, before) && before < from && to <= after && isWhole(name, after), `the pictures of ${name} are of ${before} and ${after}, not of before and after ${from} to ${to}`);
  }
  assert.equal(panels.hand, END);
}
// The machine stays where it is in the window while the way goes on: the picture is held without a jump.
for (const form of Object.keys(PICTURE)) {
  let before = heldAt(0, form);
  for (const time of steps(0, ANSWER, 5000)) {
    const place = heldAt(time, form);
    assert.ok(place > 0.25 && place < 0.75, `${form}: the picture is held at ${place} at ${time}`);
    assert.ok(Math.abs(place - before) < 0.002, `${form}: the picture jumps from ${before} to ${place} at ${time}`);
    before = place;
  }
}

// ---- Paints ----
assert.deepEqual(SCHEMES, Object.keys(PAINTS), 'the paints of the page are those of the engine');
for (const lang of LANGS) assert.deepEqual(Object.keys(HOME[lang].schemes), SCHEMES);
// The film shows the first paint. The others are tables of 33 x 33 x 33 colors (film/screen.js).
const tables = path.join(site, 'src/home-page/film/paints'), STEPS = constantOf('STEPS', 'src/home-page/film/screen.js');
assert.deepEqual(fs.readdirSync(tables).sort(), SCHEMES.slice(1).map((name) => `${name}.bin`).sort(), 'the tables of the other paints');
for (const file of fs.readdirSync(tables)) assert.equal(fs.statSync(path.join(tables, file)).size, 3 * STEPS ** 3, `${file} is not a table of ${STEPS} steps`);

// ---- The places on the photographs ----
// The styles have the places of the lights as shares of the photograph, and
// the photograph was rendered with the camera of the engine.
const styles = postcss.parse(read('src/home-page/home.css'));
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
const TALL = '(max-aspect-ratio: 4/5)';
for (const [name, media, before] of [['wide', '', ''], ['tall', TALL, ''], ['low', '', '[data-low] ']]) {
  const { width, height, axis, placeOf: shareOf } = PHOTOGRAPHS[name], at = (what) => `${name}: ${what}`;
  const own = (property) => Number(styleOf(`${before}.photo`, property, media));
  assert.deepEqual([own('--width'), own('--height')], [width, height], at('the size of the photograph in home.css'));
  /** Where a point of the engine is in the photograph, in percent */
  const placeOf = (p) => shareOf(p).map((share) => share * 100);
  const compare = (selector, properties, p, what) => properties.forEach((property, i) => {
    near(parseFloat(styleOf(selector, property, media)), placeOf(p)[i], 0.1, at(`${property} of ${selector} in home.css, ${what}`));
  });
  near(own('--on-line') * 100, placeOf(OUTLET)[0], 0.02, at('the line of the red light'));
  near(own('--point'), axis, 0.001, at('the height of the axis'));
  for (let k = 0; k < 4; k++) {
    compare(`${before}.photo .n${k}`, ['--x', '--y'], intakePoint(k, 0.30), `where a request goes in at inlet ${k + 1}`);
    compare(`${before}.photo .n${k}`, ['--mouth-x', '--mouth-y'], intakePoint(k, 0.26), `the mouth of inlet ${k + 1}`);
  }
  const lamp = (part) => `${before}[data-paint].photo .${part}`;
  for (const [part, p, what] of [['spark', OUTLET, 'where the red light comes out'], ['spot', [OUTLET[0], FLOOR, OUTLET[2]], 'where it reaches the floor']]) {
    const [top, side] = name === 'wide' ? styleOf(lamp(part), 'inset').split(' auto auto ') : ['top', 'left'].map((property) => styleOf(lamp(part), property, media));
    near(parseFloat(top), placeOf(p)[1], 0.1, at(`the ${part} in home.css, ${what}`));
    near(parseFloat(side), placeOf(p)[0], 0.1, at(`the ${part} in home.css, ${what}`));
  }
}
// The photograph goes over into the film, whose first picture has the ruby at the same place and is held there.
for (const [form, media] of [['pc', ''], ['phone', TALL]]) {
  assert.deepEqual(PICTURE[form].first, ['--on-line', '--point'].map((property) => Number(styleOf('.photo', property, media))), `${form}: the first picture and the photograph have the ruby at different places`);
  assert.equal(heldAt(0, form), PICTURE[form].first[0], `${form}: the first picture is not held at the ruby`);
}
// The same length of the engine in both photographs, whatever it is, so that both get the size of the film
{
  const long = constantOf('LONG', 'src/home-page/film/photo-way.js'), radiusOf = ({ ruby, width, height }) => ruby.radius * width / height;
  near((long.phone / radiusOf(PHOTOGRAPHS.tall)) / (long.pc / radiusOf(PHOTOGRAPHS.wide)), 1, 0.001, 'film/photo-way.js measures the two photographs with different lengths of the engine');
}

// ---- The pictures in the window ----
/** Whether a media query of the styles is true in a window, with the usual size of text */
const holds = (media, width, height) => media.split(' and ').filter(Boolean).every((one) => {
  const [, side, what, value, per] = /^\((min|max)-(width|aspect-ratio): ([\d.]+)(?:em|\/([\d.]+))\)$/.exec(one) ?? [];
  const [got, limit] = what === 'width' ? [width, value * 16] : [width / height, value / per];
  return side === 'min' ? got >= limit : got <= limit; // no other query, such as the one for print
});
/** [the media query, the value] of a property in the rules with this selector, in their order */
const declared = new Map(), declarationsOf = (selector, property) => {
  const key = `${selector} ${property}`;
  if (!declared.has(key)) {
    declared.set(key, []);
    styles.walkRules((rule) => { if (rule.selectors.includes(selector)) rule.each((one) => { if (one.prop === property) declared.get(key).push([mediaOf(rule), one.value]); }); });
  }
  return declared.get(key);
};
const valueIn = (selector, property, width, height) => declarationsOf(selector, property).findLast(([media]) => holds(media, width, height))?.[1];
/** A length of the styles in px */
function lengthIn(value, width, height) {
  let text = value;
  while (text.includes('var(')) text = text.replace(/var\((--[\w-]+)\)/, (_, name) => `(${valueIn(':root[data-home]', name, width, height)})`);
  const units = { px: 1, rem: 16, vw: width / 100, svh: height / 100 };
  return new Function(`return ${text.replace(/env\([^()]*\)/g, '0').replace(/([\d.]+)(px|rem|vw|svh)/g, (_, size, unit) => size * units[unit]).replace(/\bcalc\b/g, '').replace(/\b(?=(?:min|max)\()/g, 'Math.')};`)();
}
/** What stands over the pictures in a window: the lower edge of the header, and the upper ones of the heading of a scene and of the names at the end */
function wordsIn(width, height) {
  const at = (selector, property) => valueIn(selector, property, width, height), long = (value) => lengthIn(value, width, height);
  const lines = 2 * long('var(--heading)') * Number(at('.home :is(h1, h2, .says) .phrase', 'line-height')), isBeside = at('.words', 'bottom') === 'auto';
  const words = isBeside ? parseFloat(at('.words', 'top')) / 100 * height - lines / 2 : height - long(at('.words', 'bottom')) - lines;
  return { width, height, isBeside, header: long('var(--bar)'), words, names: long(at('.names', 'top')) };
}
const PLAN = 'src/home-page/film/plan.js', SCENE = constantOf('SCENE', PLAN), RING = constantOf('RING', PLAN);
const moments = SCENE_ASKS.flatMap((name) => visits(name).flatMap(([, isThere, goes]) => [isThere, goes])), counts = { beside: 0, below: 0 }, tight = [];
// While the tokens pile up, the bar with the line of Ruby goes down in the tall pictures, and they go up.
const piling = [56.4, 58.5, 60.6, 62];
for (let width = 320; width <= 2560; width += 23) {
  for (let height = Math.max(560, Math.ceil(width / 3.2)); height <= Math.min(1600, width * 2.4); height += 27) {
    const { isBeside, ...over } = wordsIn(width, height), { header, words, names } = over, form = width * 5 <= height * 4 ? 'phone' : 'pc', { shape, last } = PICTURE[form], where = `${width}x${height}`;
    counts[isBeside ? 'beside' : 'below']++;
    if (isBeside) {
      // Beside the words the machine covers the window, and keeps its size.
      const { high, above } = frameOf(form, over);
      assert.ok(form === 'pc' && high * shape >= width - 1e-9 && above >= 0 && high - above >= height, `${where}: a picture of ${high.toFixed(0)} px, ${above.toFixed(0)} of them above the window, does not cover it`);
      for (const time of steps(0, END, 24)) assert.deepEqual(frameOf(form, over, time), { high, above }, `${where}: the machine beside the words has another size or place at ${time}`);
      continue;
    }
    // A scene is between the header and its heading while the heading is there. In the lowest windows its upper edge is
    // behind the header, and a picture that is nearly as wide as the window covers it, for a few pixels of the heading's
    // first line, above its letters.
    for (const time of [...moments, ...piling]) {
      const { high, above } = frameOf(form, over, time), [from, to] = [SCENE[form][0], form === 'phone' ? barAt(time) : SCENE[form][1]].map((share) => share * high - above);
      if (!piling.includes(time)) assert.ok(from >= header - 16 && from < 0.3 * height, `${where}: at ${time}, a scene starts at ${from.toFixed(0)}, and the header ends at ${header}`);
      if (to > words + 5) tight.push([to - words, `${where}: at ${time}, a scene ends at ${to.toFixed(0)}, over its heading, which starts at ${words.toFixed(0)}`]);
    }
    const { high, above } = frameOf(form, over, END), middle = last[1] * high - above;
    if (form === 'phone') {
      // The last ruby is in the middle between the header and the names. What does not fit between them is as wide as the window.
      const ring = RING * high;
      assert.ok(above >= 0 && (above === 0 || Math.abs(middle - (header + names) / 2) < 1), `${where}: the last ruby is at ${middle.toFixed(0)}, not in the middle between ${header} and ${names.toFixed(0)}`);
      assert.ok(ring <= names - header || Math.abs(ring - 0.9 * width) < 1, `${where}: the ring around the last ruby is ${ring.toFixed(0)} px high, with ${(names - header).toFixed(0)} px between the header and the names`);
    } else {
      // The last picture covers the window, or shows most of its width with the same dark above and below it.
      const share = width / (high * shape);
      assert.ok(share <= 1 + 1e-9 && share >= 0.6 - 1e-9, `${where}: the last picture shows ${share.toFixed(2)} of its width`);
      assert.ok(high >= height - 1e-9 ? above >= 0 && high - above >= height : Math.abs(above / (high - height) - 0.5) < 0.02, `${where}: the last picture of ${high.toFixed(0)} px starts ${above.toFixed(0)} px above the window`);
    }
  }
}
assert.ok(Math.min(...Object.values(counts)) > 1000, `${Object.values(counts).join(' and ')} windows`);
assert.deepEqual(tight.sort(([a], [b]) => b - a).map(([, what]) => what).slice(0, 3), [], `in ${new Set(tight.map(([, what]) => what.split(':')[0])).size} windows a scene lies over its heading, for example`);

// ---- The words ----
// Typesetting adds elements for the lines, and changes no word.
const text = (html) => html.replace(/<[^>]*>/g, '').replaceAll('&lt;', '<').replaceAll('&quot;', '"').replaceAll('&#39;', "'").replaceAll('&gt;', '>').replaceAll('&amp;', '&');
for (const lang of LANGS) {
  const { title, scenes } = HOME[lang];
  for (const line of [title, ...Object.values(scenes)].flat()) {
    const html = largeLine(line);
    assert.equal(text(html), line);
    assert.equal(html.match(/class="phrase"/g).length, 1, 'a large line is one phrase');
  }
  for (const [name, lines] of Object.entries(scenes)) assert.equal(lines.length, 2, `the heading of ${name} has two lines (${lang}): what it is about, and what has happened`);
  for (const [name, { say, lines }] of Object.entries(ASKS[lang])) {
    assert.equal(text(askLines(lines)), askText(lang, name));
    assert.equal(say.length, 2, `what one says for ${name} has two lines (${lang})`);
    assert.ok(askText(lang, name).startsWith(say.join(lang === 'ja' ? '' : ' ')), `the text of ${name} starts with what one says (${lang})`);
  }
  // The reader's own words take one line of the text, and nothing else changes.
  const [without, own] = [ownText(lang, '').split('\n'), ownText(lang, 'a & b').split('\n')];
  assert.equal(text(askLines(OWN[lang].lines)), without.join('\n'));
  assert.deepEqual([without[OWN_LINE], own[OWN_LINE]], [OWN[lang].open, `${OWN[lang].goal}a & b`]);
  assert.deepEqual(own.toSpliced(OWN_LINE, 1), without.toSpliced(OWN_LINE, 1));
}
assert.deepEqual(Object.keys(ASKS.ja), Object.keys(ASKS.en), 'the asks have another order in the other language');
assert.throws(() => largeLine('Xyz'), /does not know the space before X/, 'a line that would not start at the edge');
assert.deepEqual(Object.keys(RUBY), ['file', ...SCENE_ASKS], 'every scene has its Ruby (check-home.mjs compares the lines with the file)');

// ---- The file that a window takes ----
// stills.mjs finds the pictures with a function of Vite, so the Vite of the
// build loads it.
const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'home-page-'));
const { createServer } = await import(pathToFileURL(createRequire(createRequire(import.meta.url).resolve('astro/package.json')).resolve('vite')));
const vite = await createServer({ root: site, cacheDir, configFile: false, logLevel: 'error', appType: 'custom', server: { middlewareMode: true, watch: null, ws: false }, optimizeDeps: { noDiscovery: true, include: [] } });
let pictures = 0;
try {
  const { pictureOf } = await vite.ssrLoadModule('/src/home-page/stills.mjs');
  const formOf = (src) => /\/[a-z]+\d?-([a-z]+)[-.]/.exec(src)[1];
  /** The form that a browser takes: the first source whose condition the window meets, or the image */
  const takes = ({ sources, img }, width, height, type) => {
    const source = sources.find((one) => one.type === type && (!one.media || (one.media === TALL && width * 5 <= height * 4)));
    return formOf(source?.srcset ?? img.src);
  };
  const scenes = SCENE_ASKS.flatMap((name) => ['a', 'b'].map((moment) => `panel-*-${name}-${moment}`));
  for (const name of [...SCHEMES.map((scheme) => `see-*-${scheme}`), 'dark-*', 'gem0-*', 'gem1-*', 'beam0-*', ...scenes, 'panel-*-hand']) {
    const picture = pictureOf(name);
    for (const type of ['image/avif', 'image/webp']) {
      for (const [width, height, want] of [[1440, 900, 'pc'], [402, 874, 'phone'], [768, 1024, 'phone'], [800, 1000, 'phone'], [801, 1000, 'pc'], [844, 390, 'pc']]) {
        assert.equal(takes(picture, width, height, type), want, `${name} in a window of ${width}x${height}, as ${type}`);
      }
    }
    pictures++;
  }
  for (const name of [...SCHEMES.map((scheme) => `see-*-${scheme}`), 'dark-*', 'gem0-*', 'gem1-*', 'beam0-*']) {
    for (const type of ['image/avif', 'image/webp']) assert.ok(['short', 'pc'].includes(takes(pictureOf(name, true), 390, 664, type)), `${name} in a low window`);
  }
  assert.equal(takes(pictureOf('see-*-midnight', true), 390, 664, 'image/avif'), 'short', 'a low window gets the photograph without its sides');
  assert.throws(() => pictureOf('see-*-unknown'), /src\/home-page\/stills\/see-\w+-unknown-\d+\.\w+ is missing/, 'a picture that is not there stops the build');
} finally {
  await vite.close();
  fs.rmSync(cacheDir, { recursive: true, force: true });
}

console.log(`test-home-page: ok; the film in ${WINDOWS} windows and in ${SECONDS} seconds, ${NAMES.length} parts with their words and asks, the places on three photographs, the machine beside the words of ${counts.beside} windows and above those of ${counts.below} others, the words of both languages, and the forms of ${pictures} pictures`);

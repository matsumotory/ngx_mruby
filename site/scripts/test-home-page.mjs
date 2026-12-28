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
import { OUTLET, RUBY as STONE } from '../art/engine/model/engine.js';
import { SCHEMES as PAINTS } from '../art/engine/model/paint.js';
import { ASKS, LIST, OWN, SCENE_ASKS, askText } from '../src/home-page/asks.mjs';
import { clamp, mix, smooth, through } from '../src/home-page/film/curve.js';
import { ANSWER, ANSWERS, END, OFFERS, PICTURE, READS, SECONDS, SHEET, SIGNS, WINDOWS, WORDS, askAt, barAt, frameOf, heldAt, nearerAt, partAt, placeOfSign, play, scroll, signAt } from '../src/home-page/film/plan.js';
import { SCHEMES } from '../src/home-page/film/schemes.mjs';
import { PANELS } from '../src/home-page/panels.mjs';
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
const SCENES = Object.keys(HOME.en.scenes), PARTS = ['see', ...SCENES, 'hand'], NAMES = ['see', 'enter', ...SCENES, 'name', 'hand'];
assert.deepEqual(Object.keys(WORDS), NAMES, 'the words of the film are those of the parts of the page, in their order');
assert.deepEqual(Object.keys(ANSWERS), [...SCENES, 'name'], 'what every scene and the name of the software say has its moment');
assert.deepEqual(Object.keys(OFFERS), Object.keys(SCENE_ASKS), 'the button of every scene that has one comes at a moment');
const RESTS = JSON.parse(`[${/^RESTS = \[([^\]]*?),?\s*\]/m.exec(read('art/film/times.py'))[1]}]`), REACH = constantOf('REACH', 'src/home-page/film/player.js');
let gone = -Infinity;
for (const name of NAMES) {
  const [comes, isThere, goes, isGone] = WORDS[name], answer = ANSWERS[name], offer = OFFERS[name];
  assert.equal(WORDS[name].length, 4, `the times of ${name}`);
  assert.ok(gone <= comes, `the words of ${name} come before what was there has gone`);
  assert.ok(comes < isThere && isThere <= goes && goes < isGone, `the words of ${name} go before they have come`);
  gone = isGone;
  // First what one asks, then what has happened, then the button to try it
  if (answer) assert.ok(isThere <= answer[0] && answer[0] < answer[1] && answer[1] <= goes, `the answer of ${name} comes from ${answer.join(' to ')}, not while its first line is there`);
  if (offer) assert.ok(answer[1] <= offer[0] && offer[0] < offer[1] && offer[1] <= goes, `the button of ${name} comes from ${offer.join(' to ')}, not after the answer`);
  // The reader who lets the page scroll by itself has the time to read each of them, and the one who scrolls does not pass
  // by them. But nobody waits for them either: two lines are read in a second.
  for (const [table, unit, least] of [[play, 'seconds', { first: 1, both: 1.9, answer: 2, button: 2.4 }], [scroll, 'windows', { first: 0.1, both: 0.45, answer: 0.35, button: 0.4 }]]) {
    const for_ = (from, to) => table.inverse(Math.min(END, to)) - table.inverse(from), tell = (what, long, most) => assert.ok(long >= most, `${what} of ${name} for ${long.toFixed(2)} ${unit}, under ${most}`);
    if (SCENES.includes(name)) tell('one sees the first line alone', for_(comes, answer[0]), least.first);
    if (name !== 'see' && name !== 'hand') tell('one sees both lines', for_(answer?.[1] ?? isThere, goes), answer ? least.answer : least.both);
    if (offer) {
      tell('one sees the button', for_(offer[1], goes), least.button);
      assert.ok(for_(offer[1], goes) <= 1.4 * least.button, `the button of ${name} for ${for_(offer[1], goes).toFixed(2)} ${unit}, over ${(1.4 * least.button).toFixed(2)}`);
    }
  }
  // Where the film rests, it goes to a larger picture nearby. The answer and the button are there in that one, too.
  for (const at of offer ? steps(offer[1], goes, 200) : []) {
    const near = RESTS.reduce((best, time) => (Math.abs(time - at) < Math.abs(best - at) ? time : best), Infinity);
    if (Math.abs(near - at) <= REACH) assert.ok(near >= offer[1] && near <= goes, `at ${at.toFixed(2)} the film rests at ${near}, where the button of ${name} is not there`);
  }
}
// One thing at a time: the line of Ruby can be read as it was, its letter turns, the new line is there alone, and then the
// heading goes on. Two things that change at once are both missed. From 31.6 on, the camera is near enough to read the line.
{
  const [, from, to] = /\['lines'\] = dict\(\s*route=k\(t, \(([\d.]+), 0\), \(([\d.]+), 1\)\)/.exec(read('art/film/timeline.py')).map(Number);
  const turned = (time) => smooth(0, 1, smooth(from, to, time)), at = (share) => steps(from, to, 1000).find((time) => turned(time) >= share); // set_line() in art/film/rig.py
  const [turns, stands] = [at(0.1), at(0.9)], sec = (time) => play.inverse(time);
  assert.ok(sec(turns) - sec(31.6) >= 1.4, `the line as it was can be read for ${(sec(turns) - sec(31.6)).toFixed(2)} seconds, under 1.4`);
  assert.ok(sec(stands) - sec(turns) <= 0.8, `the letter turns for ${(sec(stands) - sec(turns)).toFixed(2)} seconds, over 0.8`);
  assert.ok(sec(ANSWERS.route[0]) - sec(stands) >= 0.9, `the new line is there alone for ${(sec(ANSWERS.route[0]) - sec(stands)).toFixed(2)} seconds, under 0.9`);
  // The camera is still while the heading goes on and is read, and leaves at 34.5.
  assert.ok(sec(34.5) - sec(ANSWERS.route[0]) >= 1.1, `the camera waits for the heading for ${(sec(34.5) - sec(ANSWERS.route[0])).toFixed(2)} seconds, under 1.1`);
  // The first line of the heading can be read before it steps back for the line on the machine.
  assert.ok(sec(READS.route[0]) - sec(WORDS.route[1]) >= 1 && READS.route[1] <= 31.6, `the heading steps back from ${READS.route.join(' to ')}`);
}
// A small picture stands for each part while the pictures of the way are late: one with the machine as it is where its words are.
for (const [i, name] of NAMES.entries()) {
  for (const time of steps(Math.max(0, WORDS[name][0]), Math.min(END, WORDS[name][3]), 50)) {
    assert.equal(partAt(time), i, `${time.toFixed(1)} belongs to ${NAMES[partAt(time)]}, and not to ${name}, whose words are there`);
    const sign = signAt(time);
    assert.ok(name === 'see' ? sign === -1 : partAt(SIGNS[sign]) === i, `at ${time.toFixed(1)}, the picture of ${SIGNS[sign]} stands for ${name}`);
  }
}
assert.ok(SIGNS.every((time) => RESTS.includes(time)), 'the small pictures are made from those at which the film rests (RESTS in art/film/times.py)');
for (const [form, [across, down]] of Object.entries(SHEET)) {
  assert.equal(across * down, SIGNS.length, `the file of ${form} has ${across} by ${down} pictures`);
  const places = SIGNS.map((_, i) => placeOfSign(i, form)).map(([w, , x, , h, y]) => [x, y, x + w, y + h].map((at) => at.toFixed(4)).join());
  assert.equal(new Set(places).size, SIGNS.length, `two pictures of ${form} have the same place in the file`);
  assert.ok(places.every((place) => place.split(',').every((at) => at >= 0 && at <= 1)), `a picture of ${form} is beside the file`);
}
/** Whether the words are whole at a time */
const isWhole = (name, time) => WORDS[name][1] <= time && time <= WORDS[name][2];
assert.ok(isWhole('see', 0), 'the title is there at the start');
assert.ok(isWhole('hand', END) && isWhole('hand', ANSWER), 'the words at the end stay');
// The ask of the header fits what one reads, and it is one of the asks in both languages.
for (const time of steps(0, ANSWER, 5000)) {
  const ask = askAt(time), part = SCENES.find((name) => time >= WORDS[name][0] && time <= WORDS[name].at(-1));
  assert.ok(LANGS.every((lang) => ASKS[lang][ask]), `there is no ask ${ask}, which the header offers at ${time}`);
  if (part) assert.equal(ask, SCENE_ASKS[part] ?? SCENE_ASKS.tools, `the header offers the ask ${ask} at ${time.toFixed(1)}, beside the heading of ${part}`);
}
assert.deepEqual([askAt(0), askAt(END)], ['docker', 'docker'], 'the header offers the trial at the start and at the end');
// A window that changes between the two forms of the page keeps the part that the reader sees (page.js).
{
  const [times, from] = ['TIMES', 'FROM'].map((name) => constantOf(name, 'src/home-page/page.js'));
  assert.deepEqual([times.length, from.length], [PARTS.length, PARTS.length], 'page.js knows the times of each part');
  PARTS.forEach((name, i) => {
    assert.ok(isWhole(name, times[i]), `page.js goes to ${times[i]} for ${name}, where its words are not whole`);
    if (OFFERS[name]) assert.ok(times[i] >= OFFERS[name][1], `page.js goes to ${times[i]} for ${name}, where its button is not there yet`);
    if (i) assert.ok(from[i] >= WORDS[PARTS[i - 1]].at(-1) && from[i] <= WORDS[name][0], `for page.js, ${name} starts at ${from[i]}, not between the words of ${PARTS[i - 1]} and its own`);
  });
}
// Where the parts stand below each other, a scene has a picture of the moment after its answer, and the scenes with more
// to see one of the moment before it. The whole heading is there in both.
assert.deepEqual(Object.keys(PANELS), [...SCENES, 'hand'], 'every scene and the end of the page have their pictures');
for (const name of SCENES) {
  Object.entries(PANELS[name]).forEach(([picture, time], i, all) => {
    const isAfter = i === all.length - 1;
    assert.ok(isWhole(name, time) && (isAfter ? time >= ANSWERS[name][1] : time < ANSWERS[name][0]), `the picture ${picture} is of ${time}, not of ${isAfter ? 'after' : 'before'} the answer of ${name}`);
  });
}
assert.deepEqual(PANELS.hand, { hand: END });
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
// The styles have the place of the ruby and of its glow as shares of the
// photograph, which was rendered with the camera of the engine.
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
const TALL = '(max-aspect-ratio: 17/20)';
for (const [name, media, before] of [['wide', '', ''], ['tall', TALL, ''], ['low', '', '[data-low] ']]) {
  const { width, height, axis, placeOf: shareOf } = PHOTOGRAPHS[name], at = (what) => `${name}: ${what}`;
  const own = (property) => Number(styleOf(`${before}.photo`, property, media));
  assert.deepEqual([own('--width'), own('--height')], [width, height], at('the size of the photograph in home.css'));
  /** Where a point of the engine is in the photograph, in percent */
  const placeOf = (p) => shareOf(p).map((share) => share * 100);
  near(own('--on-line') * 100, placeOf(OUTLET)[0], 0.02, at('the line of the red light'));
  near(own('--point'), axis, 0.001, at('the height of the axis'));
  // The glow is a square around the ruby.
  const glow = `${before}[data-paint].photo .glow`, [top, left] = styleOf(glow, 'inset', media).split(' auto auto ').map(parseFloat), side = parseFloat(styleOf(glow, 'width', media));
  const [across, down] = placeOf([0, 0, STONE.z]);
  near(left + side / 2, across, 0.1, at('the middle of the glow in home.css, across'));
  near(top + (side / 2) * (width / height), down, 0.1, at('the middle of the glow in home.css, down'));
}
// The photograph goes over into the film, whose first picture has the ruby at the same place and is held there. The plan
// has it as it was rendered, which is up to two pixels of a tablet beside it. check-home-film.mjs measures the rest.
for (const [form, media] of [['pc', ''], ['phone', TALL]]) {
  ['--on-line', '--point'].forEach((property, i) => near(PICTURE[form].first[i], Number(styleOf('.photo', property, media)), 0.002, `${form}: where the first picture and the photograph have the ruby`));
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
/** What stands over the pictures in a window: the lower edge of the header, and the upper ones of the heading of a scene and of what stands below the last ruby */
function wordsIn(width, height) {
  const at = (selector, property) => valueIn(selector, property, width, height), long = (value) => lengthIn(value, width, height);
  const lines = 2 * long('var(--heading)') * Number(at('.home :is(h1, h2, .large, .says) .phrase', 'line-height')), isBeside = at('.words', 'bottom') === 'auto';
  const words = isBeside ? parseFloat(at('.words', 'top')) / 100 * height - lines / 2 : height - long(at('.words', 'bottom')) - lines;
  return { width, height, isBeside, header: long('var(--bar)'), words, names: long(at('.more', 'top')) };
}
const PLAN = 'src/home-page/film/plan.js', SCENE = constantOf('SCENE', PLAN), RING = constantOf('RING', PLAN);
const moments = SCENES.flatMap((name) => WORDS[name].slice(1, 3)), counts = { beside: 0, below: 0 }, tight = [];
// While the tokens pile up, the bar with the line of Ruby goes down in the tall pictures, and they go up.
const piling = [56.4, 58.5, 60.6, 62];
for (let width = 320; width <= 2560; width += 23) {
  for (let height = Math.max(560, Math.ceil(width / 3.2)); height <= Math.min(1600, width * 2.4); height += 27) {
    const { isBeside, ...over } = wordsIn(width, height), { header, words, names } = over, form = width * 20 <= height * 17 ? 'phone' : 'pc', { shape, last } = PICTURE[form], where = `${width}x${height}`;
    counts[isBeside ? 'beside' : 'below']++;
    if (isBeside) {
      // Beside the words the machine covers the window, and keeps its size.
      const { high, above } = frameOf(form, over);
      assert.ok(form === 'pc' && high * shape >= width - 1e-9 && above >= 0 && high - above >= height, `${where}: a picture of ${high.toFixed(0)} px, ${above.toFixed(0)} of them above the window, does not cover it`);
      for (const time of steps(0, END, 24)) {
        const at = frameOf(form, over, time), nearer = nearerAt(time);
        assert.ok(Math.abs(at.high - high * nearer) < 1e-6 && Math.abs(at.above - ((height / 2 + above) * nearer - height / 2)) < 1e-6, `${where}: the machine beside the words has another size or place at ${time}`);
      }
      continue;
    }
    // A scene is between the header and its heading while the heading is there. In the lowest windows its upper edge is
    // behind the header, and a picture that is nearly as wide as the window covers it, for a few pixels of the heading's
    // first line, above its letters.
    for (const time of [...moments, ...piling]) {
      const { high, above } = frameOf(form, over, time), [from, to] = [SCENE[form][0], form === 'phone' ? barAt(time) : SCENE[form][1]].map((share) => share * high - above);
      if (!piling.includes(time)) assert.ok(from >= header - 22 && from < 0.3 * height, `${where}: at ${time}, a scene starts at ${from.toFixed(0)}, and the header ends at ${header}`);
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
  const { title, enter, scenes, name: end } = HOME[lang];
  for (const line of [title, enter, ...Object.values(scenes), end].flat()) {
    const html = largeLine(line);
    assert.equal(text(html), line);
    assert.equal(html.match(/class="phrase"/g).length, 1, 'a large line is one phrase');
    assert.equal(largeLine(line, 'answer'), html.replace('class="phrase"', 'class="phrase answer"'), 'an answer is the same line');
  }
  for (const [name, lines] of Object.entries({ enter, ...scenes, name: end })) assert.equal(lines.length, 2, `the words of ${name} have two lines (${lang}): what it is about, and what happens`);
  for (const [name, { say, lines }] of Object.entries(ASKS[lang])) {
    assert.equal(text(askLines(lines)), askText(lang, name));
    assert.equal(say.length, 2, `what one says for ${name} has two lines (${lang})`);
    assert.ok(askText(lang, name).startsWith(say.join(lang === 'ja' ? '' : ' ')), `the text of ${name} starts with what one says (${lang})`);
  }
  assert.equal(text(askLines(OWN[lang])), askText(lang, 'words'));
  assert.equal(askLines(OWN[lang]).match(/class="line goal"/g).length, 1, 'the own words of the reader have one line for what the reader wants');
}
assert.deepEqual(Object.keys(ASKS.ja), Object.keys(ASKS.en), 'the asks have another order in the other language');
assert.deepEqual(['docker', ...Object.values(SCENE_ASKS), ...LIST.filter((name) => name !== 'words')], Object.keys(ASKS.en), 'every ask has one place: the button at the end of the page, that of a scene, or the list');
assert.equal(LIST.at(-1), 'words', 'the list ends with the own words of the reader');
assert.throws(() => largeLine('Xyz'), /does not know the space before X/, 'a line that would not start at the edge');
assert.deepEqual(Object.keys(RUBY), ['file', ...SCENES], 'every scene has its Ruby (check-home.mjs compares the lines with the file)');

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
    const source = sources.find((one) => one.type === type && (!one.media || (one.media === TALL && width * 20 <= height * 17)));
    return formOf(source?.srcset ?? img.src);
  };
  const panels = Object.values(PANELS).flatMap((one) => Object.keys(one)).map((name) => `panel-*-${name}`);
  for (const name of [...SCHEMES.map((scheme) => `see-*-${scheme}`), 'gem1-*', ...panels]) {
    const picture = pictureOf(name);
    for (const type of ['image/avif', 'image/webp']) {
      for (const [width, height, want] of [[1440, 900, 'pc'], [402, 874, 'phone'], [768, 1024, 'phone'], [1032, 1253, 'phone'], [850, 1000, 'phone'], [851, 1000, 'pc'], [844, 390, 'pc']]) {
        assert.equal(takes(picture, width, height, type), want, `${name} in a window of ${width}x${height}, as ${type}`);
      }
    }
    pictures++;
  }
  for (const name of [...SCHEMES.map((scheme) => `see-*-${scheme}`), 'gem1-*']) {
    for (const type of ['image/avif', 'image/webp']) assert.ok(['short', 'pc'].includes(takes(pictureOf(name, true), 390, 664, type)), `${name} in a low window`);
  }
  assert.equal(takes(pictureOf('see-*-midnight', true), 390, 664, 'image/avif'), 'short', 'a low window gets the photograph without its sides');
  assert.throws(() => pictureOf('see-*-unknown'), /src\/home-page\/stills\/see-\w+-unknown-\d+\.\w+ is missing/, 'a picture that is not there stops the build');
} finally {
  await vite.close();
  fs.rmSync(cacheDir, { recursive: true, force: true });
}

// ---- Between two pictures, both are moved to the same place (film/screen.js) ----
{
  const { between, carried } = await import('../src/home-page/film/screen.js');
  const move = [1200, -300, 500, 100, 900, -700, 20, -10], wholeOf = (move) => [1, 0, 0, 0, 1, 0, 0, 0, 1].map((one, i) => one + (move[i] ?? 0) / 1e5), whole = wholeOf(move);
  const by = (m, [x, y]) => { const w = m[6] * x + m[7] * y + m[8]; return [(m[0] * x + m[1] * y + m[2]) / w, (m[3] * x + m[4] * y + m[5]) / w]; };
  const isAt = (got, want, what) => assert.ok(Math.hypot(got[0] - want[0], got[1] - want[1]) < 1e-9, `${what}: ${got}, not ${want}`);
  for (const place of [[0, 0], [0.3, 0.7], [1, 0.4]]) {
    for (const k of [0, 0.25, 0.5, 1]) {
      const [toA, toB] = between(move, k);
      isAt(by(whole, by(toA, place)), by(toB, place), `a place between two pictures, at ${k}`);
    }
    isAt(by(between(move, 0)[0], place), place, 'the first picture alone stays as it is');
    isAt(by(between(move, 1)[1], place), place, 'the second picture alone stays as it is');
    isAt(by(between([], 0.5)[1], place), place, 'pictures that do not move stay as they are');
    // A picture that stands in for a later one, or for an earlier one, lies where the camera has taken it.
    const moves = [move, [-800, 200, 900, 0, -500, 400, 0, 30], [300, 0, -600, -100, 700, 200, -20, 0]];
    for (const k of [0, 0.4, 1]) {
      isAt(by(carried(moves, 1, 1 + k), place), by(between(moves[1], k)[0], place), `the picture before a place, at ${k}`);
      isAt(by(carried(moves, 2, 1 + k), place), by(between(moves[1], k)[1], place), `the picture after a place, at ${k}`);
    }
    isAt(by(wholeOf(moves[2]), by(wholeOf(moves[1]), by(wholeOf(move), by(carried(moves, 0, 3), place)))), place, 'a picture for the third one after it');
    isAt(by(carried(moves, 3, 0), place), by(wholeOf(moves[2]), by(wholeOf(moves[1]), by(wholeOf(move), place))), 'a picture for the third one before it');
    isAt(by(carried(moves, 3, 3), place), place, 'a picture for itself');
  }
  // It never goes so far that much of the window lies beside it.
  const fast = Array(20).fill([0, 0, 3000, 0, 0, 0, 0, 0]), beside = (place) => -by(carried(fast, 0, place), [0, 0.5])[0];
  assert.ok(Math.abs(beside(20) - 0.08) < 0.0005, `a picture that is late by twenty is looked for ${(100 * beside(20)).toFixed(1)} % beside its edge`);
  for (const place of steps(0, 20, 400)) assert.ok(beside(place) >= beside(Math.max(0, place - 0.05)) - 2e-4, `a picture that is late goes back at ${place.toFixed(2)}`);
}

console.log(`test-home-page: ok; the film in ${WINDOWS} windows and in ${SECONDS} seconds, ${NAMES.length} parts with their words, answers and asks, the places on three photographs, the machine beside the words of ${counts.beside} windows and above those of ${counts.below} others, the words of both languages, and the forms of ${pictures} pictures`);

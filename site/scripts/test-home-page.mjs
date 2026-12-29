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
import { MOST, QUARTER, paceOf, speedsOf, steepest } from '../art/film/pace.mjs';
import { ASKS, LIST, OWN, SCENE_ASKS, TOPICS, askText } from '../src/home-page/asks.mjs';
import { clamp, mix, smooth, through } from '../src/home-page/film/curve.js';
import { createEase } from '../src/home-page/film/ease.js';
import { ANSWER, ANSWERS, END, OFFERS, PICTURE, READS, ROUNDS, SECONDS, SHEET, SIGNS, WINDOWS, WORDS, barAt, frameOf, heldAt, nearerAt, partAt, placeOfSign, play, scroll, signAt } from '../src/home-page/film/plan.js';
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

// ---- How many pixels a device draws ----
{
  /** What a device gets in two minutes: the shares of the pixels in their order, and how many of its frames were late in the second one. `took` gives the ms of a frame, from the share and the second. The reader rests at the seconds `rests`. */
  const minutesOf = (took, { least, rests = [] } = {}) => {
    const got = [1], ease = createEase((share) => got.push(share), least), left = [...rests];
    let all = 0, late = 0;
    for (let now = 0; now < 120_000;) {
      const ms = took(got.at(-1), now / 1000);
      ease.frame(ms);
      now += ms;
      if (now > 1000 * left[0]) {
        left.shift();
        ease.rest();
      }
      if (now > 60_000) [all, late] = [all + 1, late + (ms > 24)];
    }
    return { shares: got, last: got.at(-1), late: late / all };
  };
  const shown = (ms) => Math.max(1, Math.ceil(ms / 16.7)) * 16.7; // The screen waits for the next of its frames.
  let seed = 1;
  const chance = () => { seed = (seed * 48271) % 2147483647; return seed / 2147483647; };
  assert.deepEqual(minutesOf((share) => shown(12 * share ** 2)).shares, [1], 'a device that is in time draws all pixels');
  assert.deepEqual(minutesOf((share) => shown(12 * share ** 2 + (chance() < 0.05 ? 30 : 0))).shares, [1], 'a late frame now and then changes nothing');
  assert.deepEqual(minutesOf((share, second) => (second % 6 < 3 && chance() < 0.35 ? 33.3 : 16.7)).shares, [1], 'nor do scenes in which every third frame is late');
  assert.deepEqual(minutesOf((share, second) => (second % 6 < 1.4 ? 33.3 : 16.7)).shares, [1], 'nor a fast scene in which all of them are');
  for (const [what, ms] of [['a phone that saves its battery', () => 33.3], ['a device that something else holds up', () => (chance() < 0.7 ? 40 : 16.7)]]) {
    const { shares } = minutesOf(ms, { rests: [30, 50, 70] });
    assert.ok(shares.length === 3 && shares[1] < 1 && shares[2] === 1, `${what} draws all pixels again, and for good: ${shares}`);
  }
  // What a slow device draws is what it can: it gets there in one step, and stays there.
  for (const [takes, from, to] of [[18, 0.6, 0.9], [25, 0.6, 0.75], [33, 0.6, 0.65], [50, 0.5, 0.55]]) {
    const { shares, last, late } = minutesOf((share) => shown(takes * share ** 2));
    assert.ok(shares.length === 2 && last >= from && last <= to && !late, `a device that needs ${takes} ms draws ${shares} of the pixels, and is late with ${(100 * late).toFixed(0)} % of its frames`);
  }
  assert.deepEqual(minutesOf((share) => shown(50 * share ** 2), { least: 0.7 }).shares, [1, 0.7], 'a computer never draws less than 0.7 of its pixels along each side');
  assert.deepEqual(minutesOf((share) => shown(20 + 20 * share ** 2)).shares, [1, 0.5], 'a device that is late all the same, but less, gets another number of pixels twice');
  for (const [first, second] of [[26, 12], [12, 26], [40, 20]]) { // late in some scenes only, but for as long as they take
    const { late, shares } = minutesOf((share, now) => shown((now % 16 < 8 ? first : second) * share ** 2));
    assert.ok(!late && shares.length === 2, `scenes that take ${first} and ${second} ms: ${shares}, and ${(100 * late).toFixed(0)} % of the frames are late`);
  }
  // Where the reader rests, the device tries all pixels once more.
  const busy = (share, second) => shown((second < 9 ? 50 : 12) * share ** 2);
  assert.deepEqual(minutesOf(busy).shares, [1, 0.5], 'the number of pixels changes on the way');
  assert.deepEqual(minutesOf(busy, { rests: [20, 40] }).shares, [1, 0.5, 1], 'a device that was busy when the page came gets all pixels back');
  assert.deepEqual(minutesOf(busy, { least: 0.7, rests: [20, 40] }).shares, [1, 0.7, 1], 'so does one that was late with the fewest as well');
  assert.deepEqual(minutesOf((share) => shown(50 * share ** 2), { rests: [20, 40, 60] }).shares, [1, 0.5, 1, 0.5], 'a slow one tries them once');
}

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
// "40-second tour", says the button.
assert.equal(SECONDS.toFixed(1), '40.0', `the film takes ${SECONDS} seconds, and the button says 40`);
for (const time of steps(0, 6, 120)) assert.ok(Math.max(1 - smooth(...WORDS.see.slice(2), time), smooth(...ROUNDS, time)) > 0.5, `at ${time} there is no button that lets the page go on`);
{
  const made = through(paceOf()), off = Math.max(...Array.from({ length: Math.ceil(SECONDS * 10) }, (_, i) => Math.abs(made.at(i / 10) - play.at(i / 10))));
  assert.ok(off < 0.1, `the pace of the film that goes on by itself is ${off.toFixed(2)} away from what its timetable and the machine give (node art/film/make.mjs pace)`);
  // The table has fewer lines than the way, and may be a little faster between them. Out of the light, where one place has
  // become the next, the way is already as slow as elsewhere.
  for (const form of ['pc', 'phone']) {
    const [second, speed] = speedsOf(play, form).reduce((most, one) => (one[1] > most[1] && !(play.at(one[0]) > 15.8 && play.at(one[0]) < 18) ? one : most), [0, 0]);
    assert.ok(speed <= 1.15 * MOST, `the picture goes ${speed.toFixed(1)} px in a frame at ${second.toFixed(1)} s (${form}), and at most ${MOST} are wanted`);
  }
  const [change, second] = steepest(play);
  assert.ok(change <= QUARTER, `the picture starts or stops too fast at ${second.toFixed(1)} s: ${change.toFixed(1)} px a frame more or less within a quarter of a second`);
}
assert.ok(ANSWER > END, 'the ruby answers after the end of the way');

// ---- What stands on the page at each moment ----
const SCENES = Object.keys(HOME.en.scenes), PARTS = ['see', ...SCENES, 'hand'], NAMES = ['see', 'enter', ...SCENES, 'name', 'hand'];
assert.deepEqual(Object.keys(WORDS), NAMES, 'the words of the film are those of the parts of the page, in their order');
assert.deepEqual(Object.keys(ANSWERS), [...SCENES, 'name'], 'what every scene and the name of the software say has its moment');
assert.deepEqual(Object.keys(OFFERS), Object.keys(SCENE_ASKS), 'the button of every scene that has one comes at a moment');
const RESTS = JSON.parse(`[${/^RESTS = \[([^\]]*?),?\s*\]/m.exec(read('art/film/times.py'))[1]}]`);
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
  // by them. But nobody waits for them either: two lines are read in a second. Whoever wants to look longer stops the film
  // with a press anywhere, and the button stays.
  for (const [table, unit, least] of [[play, 'seconds', { first: 0.8, both: 1.3, answer: 1.35, button: 1 }], [scroll, 'windows', { first: 0.1, both: 0.45, answer: 0.35, button: 0.4 }]]) {
    const for_ = (from, to) => table.inverse(Math.min(END, to)) - table.inverse(from), tell = (what, long, most) => assert.ok(long >= most, `${what} of ${name} for ${long.toFixed(2)} ${unit}, under ${most}`);
    if (SCENES.includes(name)) tell('one sees the first line alone', for_(comes, answer[0]), least.first);
    if (name !== 'see' && name !== 'hand') tell('one sees both lines', for_(answer?.[1] ?? isThere, goes), answer ? least.answer : least.both);
    if (offer) {
      tell('one sees the button', for_(offer[1], goes), least.button);
      assert.ok(for_(offer[1], goes) <= 1.4 * least.button, `the button of ${name} for ${for_(offer[1], goes).toFixed(2)} ${unit}, over ${(1.4 * least.button).toFixed(2)}`);
    }
  }
}
// One thing at a time: the line of Ruby can be read as it was, its letter turns, the new line is there alone, and then the
// heading goes on. Two things that change at once are both missed. From 31.6 on, the camera is near enough to read the line.
{
  const [, from, to] = /\['lines'\] = dict\(\s*route=k\(t, \(([\d.]+), 0\), \(([\d.]+), 1\)\)/.exec(read('art/film/timeline.py')).map(Number);
  const turned = (time) => smooth(0, 1, smooth(from, to, time)), at = (share) => steps(from, to, 1000).find((time) => turned(time) >= share); // set_line() in art/film/rig.py
  const [turns, stands] = [at(0.1), at(0.9)], sec = (time) => play.inverse(time);
  assert.ok(sec(turns) - sec(31.6) >= 0.85, `the line as it was can be read for ${(sec(turns) - sec(31.6)).toFixed(2)} seconds, under 0.85`);
  assert.ok(sec(stands) - sec(turns) <= 0.8, `the letter turns for ${(sec(stands) - sec(turns)).toFixed(2)} seconds, over 0.8`);
  assert.ok(sec(ANSWERS.route[0]) - sec(stands) >= 0.5, `the new line is there alone for ${(sec(ANSWERS.route[0]) - sec(stands)).toFixed(2)} seconds, under 0.5`);
  // The camera is still while the heading goes on, and leaves at 34.5. The heading stands still, and is read further then.
  assert.ok(sec(34.5) - sec(ANSWERS.route[0]) >= 0.55, `the camera waits for the heading for ${(sec(34.5) - sec(ANSWERS.route[0])).toFixed(2)} seconds, under 0.55`);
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
// Where the parts stand below each other, a scene has a picture of a moment at which what its second line says has happened,
// and the scenes with more to see one of the moment before it. The whole heading is there in both.
assert.deepEqual(Object.keys(PANELS), [...SCENES, 'hand'], 'every scene and the end of the page have their pictures');
for (const name of SCENES) {
  Object.entries(PANELS[name]).forEach(([picture, time], i, all) => {
    const isAfter = i === all.length - 1;
    assert.ok(isWhole(name, time) && (isAfter ? time > ANSWERS[name][0] : time < ANSWERS[name][0]), `the picture ${picture} is of ${time}, not of ${isAfter ? 'after' : 'before'} the answer of ${name}`);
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
  // In a narrow window the heading and the topics stand below the ruby, and end where their place starts.
  const line = Number(at('.home :is(h1, h2, .large, .says) .phrase', 'line-height')), topics = () => long(at('.handover', 'top')) - long('var(--say)') * line - long(at('.topics', 'margin-top')) - TOPICS.length * (long('var(--row)') + 1);
  return { width, height, isBeside, header: long('var(--bar)'), words, names: width < 600 ? topics() : long(at('.more', 'top')) };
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
      if (!piling.includes(time)) assert.ok(from >= header - 20 && from < 0.3 * height, `${where}: at ${time}, a scene starts at ${from.toFixed(0)}, and the header ends at ${header}`);
      if (to > words + 5) tight.push([to - words, `${where}: at ${time}, a scene ends at ${to.toFixed(0)}, over its heading, which starts at ${words.toFixed(0)}`]);
    }
    const { high, above } = frameOf(form, over, END), middle = last[1] * high - above;
    if (form === 'phone') {
      // The last ruby is in the middle between the header and the names. One that does not fit between them is as wide as the window, and its lower edge is above them.
      const ring = RING * high;
      const wanted = Math.min((header + names) / 2, names - 8 - ring / 2);
      assert.ok(above >= 0 && (above === 0 || Math.abs(middle - wanted) < 1), `${where}: the last ruby is at ${middle.toFixed(0)}, not at ${wanted.toFixed(0)} between ${header} and ${names.toFixed(0)}`);
      assert.ok(ring <= names - header || Math.abs(ring - width) < 1, `${where}: the ring around the last ruby is ${ring.toFixed(0)} px high, with ${(names - header).toFixed(0)} px between the header and the names`);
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
  assert.equal(enter.length, 1, `the light that comes in has a name, and nothing more (${lang})`);
  for (const [name, lines] of Object.entries({ ...scenes, name: end })) assert.equal(lines.length, 2, `the words of ${name} have two lines (${lang}): what it is about, and what happens`);
  for (const [name, { topic, lines }] of Object.entries(ASKS[lang])) {
    assert.equal(text(askLines(lines)), askText(lang, name));
    assert.ok(!/[。、.,|]/.test(topic), `the topic ${name} is a few words (${lang})`);
  }
  assert.equal(text(askLines(OWN[lang])), askText(lang, 'words'));
  assert.equal(askLines(OWN[lang]).match(/class="line goal"/g).length, 1, 'the own words of the reader have one line for what the reader wants');
}
assert.deepEqual(Object.keys(ASKS.ja), Object.keys(ASKS.en), 'the asks have another order in the other language');
assert.deepEqual(LIST.filter((name) => name !== 'words'), Object.keys(ASKS.en), 'the list of the header has every ask');
assert.ok([...TOPICS, ...Object.values(SCENE_ASKS)].every((name) => LIST.includes(name)) && TOPICS[0] === 'use', 'the topics at the end and those of the scenes are in the list, and the first one is what the reader could use it for');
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

// ---- The machine that the canvas draws between the pictures (film/machine.js) ----
{
  const { ROWS, cameraAt, lightsAt, putParts, readMachine, seenBy } = await import('../src/home-page/film/machine.js'), { measure, sorted } = await import('../src/home-page/film/screen.js');
  for (const form of ['pc', 'phone']) {
    const file = fs.readFileSync(new URL(`../src/home-page/film/reel/${form}-machine.bin`, import.meta.url)), machine = await readMachine(new Response(file)), { times, parts, points, faces, owners } = machine;
    const index = JSON.parse(read(`src/home-page/film/reel/${form}.json`));
    assert.deepEqual(index.times.filter((time) => !times.includes(time)), [], `the machine of ${form} is not known at the times of these pictures: make both from the same way (art/film/make.mjs)`);
    assert.ok(faces.length > 1e5 && faces.every((point) => point < owners.length) && owners.every((part) => part < parts) && points.every(Number.isFinite), `the shape of ${form} is not whole`);
    // A part that is there is a stiff one: the rows of where it is have a length of 1 and stand at right angles, but for what gets longer.
    const tableAt = (time) => { const table = new Float32Array(parts * ROWS * 4); putParts(machine, time, table, 0); return table; };
    const rowsOf = (table, part) => [0, 1, 2].map((n) => [...table.subarray((n * parts + part) * 4, (n * parts + part) * 4 + 4)]), isThere = (table, part) => table[((ROWS - 1) * parts + part) * 4] > 0.5;
    for (const time of steps(0, ANSWER, 60)) {
      const table = tableAt(time), all = Array.from({ length: parts }, (_, part) => part), seen = all.filter((part) => isThere(table, part)), dot = (a, b) => [0, 1, 2].reduce((sum, n) => sum + a[n] * b[n], 0);
      const stiff = seen.map((part) => rowsOf(table, part)).filter((rows) => rows.every((row, n) => Math.abs(dot(row, row) - 1) < 2e-3 && Math.abs(dot(row, rows[(n + 1) % 3])) < 2e-3)).length;
      assert.ok(table.every(Number.isFinite) && seen.length >= 40, `${seen.length} of the ${parts} parts of ${form} are there at ${time.toFixed(1)}`);
      assert.ok(stiff > seen.length * 0.9, `${stiff} of the ${seen.length} parts of ${form} that are there at ${time.toFixed(1)} are stiff`);
    }
    // The canvas knows the floor and the walls, which are one part, from the machine: only they have the floor far from the middle.
    for (const time of [5, 40, 100]) {
      const table = tableAt(time), floors = new Set();
      owners.forEach((part, i) => {
        const [x, y, z] = [0, 1, 2].map((n) => { const k = (n * parts + part) * 4; return table[k] * points[i * 3] + table[k + 1] * points[i * 3 + 1] + table[k + 2] * points[i * 3 + 2] + table[k + 3]; });
        if (isThere(table, part) && Math.abs(z - machine.floor) < 4e-3 && Math.hypot(x, y) > 5) floors.add(part);
      });
      const walls = Array.from({ length: parts }, (_, part) => part).filter((part) => isThere(table, part) && table[((ROWS - 1) * parts + part) * 4 + 3] < 0.5);
      assert.ok(walls.length === 1 && floors.size === 1 && floors.has(walls[0]), `the canvas takes the parts ${walls} of ${form} for the floor and the walls at ${time}, and not ${[...floors]}`);
    }
    // Between two of its times the camera is on the way, and so is a part.
    const i = times.findIndex((time) => time > 40), half = (times[i] + times[i + 1]) / 2, between = (of) => { const [a, now, b] = [times[i], half, times[i + 1]].map(of); return now.every((one, n) => Math.abs(one - (a[n] + b[n]) / 2) < 2e-3); };
    assert.ok(between((time) => cameraAt(machine, time)) && between(tableAt), `the camera and the parts of ${form} are not in the middle between two times`);
    // The ruby is in the middle of the first picture's ruby, and the camera is before it.
    const [right, up, far] = seenBy(cameraAt(machine, 0), [0, 0, 0]), { first } = PICTURE[form];
    assert.ok(far > 1 && Math.hypot(right / PICTURE[form].shape + 0.5 - first[0], 0.5 - up - first[1]) < 0.05, `the camera of ${form} sees the middle of the machine at ${right}, ${up}`);
    // The lights that fly: none in the first screen, one on its way into the intake, and nothing that ends behind the camera
    const lit = (time) => lightsAt(machine, time, cameraAt(machine, time)), own = (time) => lit(time).filter(({ kind }) => kind < 4);
    // What flies while the run goes slower looks like pictures that come late.
    const mean = END / SECONDS / 4, slow = steps(0, SECONDS - 0.1, 10 * SECONDS).map((second) => [play.at(second), (play.at(second + 0.1) - play.at(second)) / 0.1]).find(([time, speed]) => speed < mean && own(time).some(({ strength }) => strength > 0.2));
    assert.ok(!slow, `${form}: at ${slow?.[0].toFixed(1)}, a light flies while the run has ${slow?.[1].toFixed(2)} of the time of the film in a second, under ${mean.toFixed(2)}`);
    assert.deepEqual([own(0).length, own(11.2).length], [0, 1], `the lights of ${form} at 0 and at 11.2`);
    const amount = (lights) => lights.reduce((sum, { gives }) => sum + gives[0], 0), burst = sorted(lit(65.6).map(measure));
    assert.ok(burst.strong <= 3 && own(65.6).length === 8, `where the token limit of ${form} bursts, ${burst.strong} of ${own(65.6).length} lights take their time at every point`);
    let last = [], images = 0;
    for (const time of steps(0, END, 6000)) {
      const now = lit(time);
      images += now.length - own(time).length;
      const all = now.map(measure), { lights, strong } = sorted(all), [given, there] = [lights.slice(0, strong), all.filter(({ kind }) => kind < 4)].map(amount);
      assert.ok(lights.length === all.length && Math.abs(given - there) < 1e-6, `the lights of ${form} at ${time.toFixed(2)} give ${there}, and the ${strong} strong ones ${given}`);
      for (const { from, to, strength, radius, span } of now) assert.ok([...from, ...to, strength, radius, ...span].every(Number.isFinite) && from[2] > 0 && to[2] > 0, `a light of ${form} at ${time.toFixed(2)}`);
      // One that arrives does not turn into the next one: none crosses the room from one fiftieth of the time to the next.
      const heads = own(time).filter(({ kind }) => kind < 1).map(({ end }) => end);
      for (const head of heads) if (heads.length <= last.length) assert.ok(Math.min(...last.map((one) => Math.hypot(...one.map((value, n) => value - head[n])))) < 0.5, `a light of ${form} jumps at ${time.toFixed(2)}`);
      last = heads;
    }
    assert.ok(images > 0, `the floor of ${form} mirrors no light`);
  }
  // A light that gets weaker goes over to the strong one little by little, and does not jump to its place.
  const one = (power, x) => ({ kind: 0, start: [x, 0, 0], end: [x, 0, 1], gives: [power, 0, 0] });
  let before = 0.3;
  for (const share of steps(0.3, 0, 300)) {
    const { lights, strong } = sorted([one(1, 0), one(share, 3)]), now = lights.slice(0, strong).find(({ start }) => start[0] === 3)?.gives[0] ?? 0;
    assert.ok(Math.abs(now - before) < 0.004, `a light with ${share.toFixed(3)} of the strongest one goes from ${before.toFixed(3)} to ${now.toFixed(3)} at once`);
    before = now;
  }
  assert.equal(before, 0, 'a light without power takes its time');
}

console.log(`test-home-page: ok; the film in ${WINDOWS} windows and in ${SECONDS} seconds, ${NAMES.length} parts with their words, answers and asks, the places on three photographs, the machine beside the words of ${counts.beside} windows and above those of ${counts.below} others, the words of both languages, and the forms of ${pictures} pictures`);

// The film of the home pages, whose pictures go on with the scroll position, in
// Chromium (site/DESIGN.md, "The way through the home page"). It needs a
// graphics processor: without one the page shows its
// parts below each other, which check-home-interaction.mjs checks, with what
// else keeps a reader from the film. Then this check says that it has looked
// at nothing and exits with 77, and check-ci.sh lists it as skipped.
//
// - Nothing of the film is loaded while the first screen comes, then its first
//   three bundles, and more when the reader goes on. The pictures keep up with
//   the reader on a slow line, and are the full ones on a fast one.
// - The film takes the place of the photograph without a jump: their edges are
//   at most one CSS pixel apart, and their light is about the same.
// - A scroll position gives the same picture on the way down, on the way up and
//   after a jump, and nothing is drawn while nothing changes.
// - The play button goes through the film by its timetable. Whatever the reader
//   does stops it, and the reader goes on from there, by hand or with the
//   button. So does what takes the film away. The other button leads back to
//   the start.
// - The header offers all topics. While a card is open, the film waits, and goes
//   on when it is closed. At the end the topics stand in the middle of the ruby, or
//   below it in a narrow window. It answers what is handed over, and is as before.
// - A link to the asks leads to the end of the film.
// - Another paint, another window and a browser without one of the codecs show the
//   same moment. Where the film cannot go on, the page shows its parts, and the
//   reader stays at the same scene.
// - The words have the contrast of WCAG 2.2 AA with what is behind them, all the
//   way and in both languages.
//
//   node scripts/check-home-film.mjs [--dist DIR] [--out DIR] [--only WORD]
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { chromium } from 'playwright';
import sharp from 'sharp';
import { LIST, askText } from '../src/home-page/asks.mjs';
import { mix } from '../src/home-page/film/curve.js';
import { ANSWER, ANSWERS, END, OFFERS, READS, SECONDS, WINDOWS, WORDS, play, scroll } from '../src/home-page/film/plan.js';
import { HOME } from '../src/home-page/text.mjs';
import { areWhole, GRAPHICS, turnTo } from './lib/home-film.mjs';
import { PHOTOGRAPHS } from './lib/home-photograph.mjs';
import { serve } from './lib/serve.mjs';
import { contrasts, linesOf } from './lib/text-contrast.mjs';

const site = path.resolve(new URL('..', import.meta.url).pathname), SKIPPED = 77;
const options = { dist: path.join(site, 'dist'), out: path.join(site, 'build-screenshots/home-film'), only: '' };
for (let i = 2; i < process.argv.length; i += 2) {
  const name = process.argv[i].slice(2), value = process.argv[i + 1];
  assert.ok(value && name in options, 'usage: check-home-film.mjs [--dist DIR] [--out DIR] [--only WORD]');
  options[name] = name === 'only' ? value : path.resolve(value);
}
const view = (width, height, deviceScaleFactor = 1) => ({ viewport: { width, height }, deviceScaleFactor });
const PC = view(1440, 900), PHONE = view(402, 874), LOW = view(390, 664);
// Windows whose words are below a wide picture: half of a large screen, and a small window
const OTHERS = { PC, PHONE, LOW, HALF: view(960, 950), LITTLE: view(800, 640), 'TALL TABLET': view(768, 1024), 'LARGE TABLET': view(1032, 1253) };
const JOINS = { ...OTHERS, LARGE: view(1920, 1080), TABLET: view(1180, 820), FLAT: view(1440, 760), HIGH: view(1366, 920) }, READ = { ...OTHERS, SMALL: view(320, 640) };
const NET = 14; // the runs after the first one of which small files come before the first move (NET in film/line.js)
// The greatest distance of the edges in CSS pixels, the least likeness of the
// edges (1: the same) and the greatest mean difference of the light (of 255)
const JOIN = { shift: 1, likeness: 0.5, light: 9 };
const SAME = 0.6; // the greatest mean difference of two pictures of one place, of 255
const CONTRAST = 4.5;
const LANG = 'ja', words = HOME[LANG];
const TOGETHER = 6; // pages at the same time, which wait for the film for most of it

fs.mkdirSync(options.out, { recursive: true });
const server = await serve(options.dist), home = `${server.url}/${LANG}/`;
const browser = await chromium.launch({ args: GRAPHICS });
const notes = [];

// ---- The page ----
const BUNDLE = /\/_astro\/(pc|phone)-(av1|h265)-(small|full|fine)-(\d+)\.[^/]*\.bin$/, INDEX = /\/_astro\/(pc|phone)\.[^/]*\.json$/, NAMES = /\/_astro\/files-(pc|phone)\.[^/]*\.js$/;
const numbers = (page) => page.evaluate(() => ({ draws: window.draws, frames: window.frames, time: Number(document.documentElement.dataset.time ?? 0), scroll: scrollY }));
const timeOf = async (page) => (await numbers(page)).time;
const BETWEEN = 22.9; // The camera moves there, in both forms.
let playsH265 = true; // Without it, a phone gets the small pictures only, and a wide window no fine ones.
/** The size of the pictures that a window gets on a fast line: a full one is shown up to 1.25 times as large as it is (index.js). */
const sizeFor = (form, width, height, dpr) => (Math.max(height, form === 'phone' ? width * 2 : width / 2) * dpr > 1.25 * (form === 'phone' ? 1440 : 960) ? 'fine' : 'full');
/** Resolves when the page has asked for no frame for a while, and the film shows the best picture of the place to which the reader has gone. */
async function rests(page) {
  const { width, height } = page.viewportSize(), form = width * 20 <= height * 17 ? 'phone' : 'pc';
  const dpr = await page.evaluate(() => devicePixelRatio), best = page.playsH265 ?? playsH265 ? sizeFor(form, width, height, dpr) : { phone: 'small', pc: 'full' }[form];
  let before = -1, quiet = 0, now;
  for (let i = 0; i < 200; i++) {
    now = await page.evaluate(() => {
      const isFilm = 'film' in document.documentElement.dataset, film = isFilm && window.ngxHome.film;
      return { frames: window.frames, pending: window.pending, shown: film?.shown, time: film?.time, isThere: film ? Math.abs(film.time - film.goal) < 0.5 : !isFilm };
    });
    quiet = now.frames === before && !now.pending && now.isThere && (now.time === undefined || now.shown === best) ? quiet + 1 : 0;
    if (quiet === 2) return;
    before = now.frames;
    await page.waitForTimeout(120);
  }
  throw new Error(`the page does not come to rest: ${JSON.stringify(now)}`);
}
/** Opens the page and counts what it draws. With `waits`, the lights of the first screen have gone on. */
// Most looks begin before all pictures are there, as on a slow line and for whoever comes back to a place on the way: then
// they come while the page moves. With `holds`, the first screen waits for all of them, as it does for most readers.
async function open(context, { prepare, url = home, waits = false, isReal = false, holds = false } = {}) {
  const page = await context.newPage();
  page.said = [];
  page.asked = [];
  page.on('console', (message) => page.said.push(message.text()));
  page.on('pageerror', (error) => page.said.push(`error: ${error.message}`));
  page.on('request', (request) => page.asked.push(request.url()));
  page.got = { bytes: 0 };
  if (!isReal) await page.addInitScript(() => { window.ngxFilmAnyway = 1; }); // all pixels, however busy this machine is
  if (!holds) await page.addInitScript(() => { window.ngxEarly = 1; });
  await page.addInitScript(() => {
    window.draws = window.frames = window.pending = window.textures = 0;
    const { drawArrays, createTexture, deleteTexture } = WebGL2RenderingContext.prototype, { requestAnimationFrame } = window;
    WebGL2RenderingContext.prototype.drawArrays = function (...values) { window.draws++; return drawArrays.apply(this, values); };
    WebGL2RenderingContext.prototype.createTexture = function () { window.textures++; return createTexture.call(this); };
    WebGL2RenderingContext.prototype.deleteTexture = function (texture) { window.textures--; return deleteTexture.call(this, texture); };
    window.requestAnimationFrame = (call) => {
      window.frames++;
      window.pending++;
      return requestAnimationFrame.call(window, (now) => { window.pending--; call(now); });
    };
  });
  await prepare?.(page);
  await page.goto(url);
  await page.evaluate(() => document.fonts.ready);
  if (waits) await page.waitForFunction(() => document.documentElement.dataset.lights === 'done' || !('film' in document.documentElement.dataset), null, { timeout: 15_000 });
  return page;
}
/** Gives the page a line of so many Mbit/s, on which an answer starts after `latency` ms, and counts what comes over it. */
async function limit(page, mbit, latency) {
  const client = await page.context().newCDPSession(page);
  await client.send('Network.enable');
  client.on('Network.dataReceived', ({ dataLength }) => { page.got.bytes += dataLength; });
  await client.send('Network.emulateNetworkConditions', { offline: false, latency, downloadThroughput: mbit * 125_000, uploadThroughput: 125_000 });
}
const sleep = (ms) => new Promise((after) => { setTimeout(after, ms); });
/** Notes what the graphics processor gets for the first time, which takes a phone long: memory, and each program with and without blending */
const noteNew = (page) => page.addInitScript(() => {
  const { prototype } = WebGL2RenderingContext, { useProgram, createTexture } = prototype, names = new Map();
  let program = 0;
  window.kinds = new Set();
  window.made = 0;
  prototype.createTexture = function () { window.made++; return createTexture.call(this); };
  prototype.useProgram = function (one) { program = names.get(one) ?? names.set(one, names.size).get(one); return useProgram.call(this, one); };
  for (const name of ['drawArrays', 'drawElements']) {
    const draw = prototype[name];
    prototype[name] = function (...all) { window.kinds.add(`${program} ${this.isEnabled(this.BLEND)}`); return draw.apply(this, all); };
  }
});
/** Whether the first screen waits for the pictures of the way, the name of its button, and how far one can scroll and has scrolled */
const waiting = (page) => page.evaluate(() => {
  const button = document.querySelector('.watch'), words = button.querySelector('span'), isWaiting = document.documentElement.dataset.loading === '';
  const name = getComputedStyle(words).visibility === 'visible' ? words.textContent : getComputedStyle(button, '::after').content === 'none' ? '' : `${getComputedStyle(button).getPropertyValue('--percent') || 0}%`;
  return { isWaiting, name, high: document.documentElement.scrollHeight, scrolled: scrollY };
});
/** The film is loaded at the first sign of the reader, here the one that a wheel begins to turn. */
async function start(page) {
  await page.evaluate(() => { dispatchEvent(new Event('wheel')); });
  await page.waitForFunction(() => window.draws > 0, null, { timeout: 15_000 }).catch(() => assert.fail(`the film does not start: ${page.said.join(' / ')}`));
}
/** Goes to a time of the film by the scroll position. */
async function goTo(page, time, steps = 1) {
  const { height } = page.viewportSize(), from = await page.evaluate(() => scrollY), to = Math.round(scroll.inverse(time) * height);
  for (let i = 1; i <= steps; i++) {
    await page.evaluate((top) => new Promise((resolve) => {
      scrollTo({ top, behavior: 'instant' });
      requestAnimationFrame(() => requestAnimationFrame(resolve));
    }), from + (to - from) * i / steps);
  }
  await rests(page);
}
const round = (page) => page.locator('.rounds [data-run]');
const stateOf = (page) => page.evaluate(() => ({ state: document.querySelector('.rounds').dataset.state, label: document.querySelector('.rounds [data-run]').getAttribute('aria-label') }));
const isFilm = (page) => page.evaluate(() => 'film' in document.documentElement.dataset);
/** The part that the reader sees: in the film the one whose words are there, and on a page of parts the one in the middle of the window */
const partOf = (page) => page.evaluate(() => {
  const parts = [...document.querySelectorAll('.part')], isMiddle = ({ top, bottom }) => top <= innerHeight / 2 && bottom > innerHeight / 2;
  return ('film' in document.documentElement.dataset ? parts.find((part) => 'shown' in part.dataset) : parts.find((part) => isMiddle(part.getBoundingClientRect())))?.dataset.words;
});
const pixels = (png) => sharp(png).removeAlpha().raw().toBuffer();
async function differs(a, b) {
  const [first, second] = await Promise.all([a, b].map(pixels));
  return first.reduce((sum, value, i) => sum + Math.abs(value - second[i]), 0) / first.length;
}
const shoot = (page, name) => page.screenshot({ path: path.join(options.out, `${name}.png`) });
/** What the canvas shows, without the words */
async function pictureOf(page, name) {
  const hidden = await page.addStyleTag({ content: '.part, .home-header, .rounds, .shade { opacity: 0 !important }' });
  const png = await shoot(page, name);
  await hidden.evaluate((element) => element.remove());
  return png;
}
/** Nothing runs and nothing is drawn. */
async function isQuiet(page, what, time = 700) {
  const before = await numbers(page);
  await page.waitForTimeout(time);
  assert.deepEqual(await numbers(page), before, `something goes on ${what}`);
}

/**
 * The golden ring around the ruby in a picture: its middle and the radius of its inner edge. On rays from a point inside
 * it, the ring begins where the color is that of gold for some pixels. Then the circle that fits the points best
 */
async function ringOf(png, [x0, y0]) {
  const { data, info: { width, height, channels } } = await sharp(png).removeAlpha().raw().toBuffer({ resolveWithObject: true });
  const isGold = (x, y) => { const i = (Math.round(y) * width + Math.round(x)) * channels, [r, g, b] = data.subarray(i, i + 3); return r > 60 && g > 0.6 * r && g < 0.92 * r && b < 0.62 * r; };
  let points = [];
  for (let k = 0; k < 180; k++) {
    const [dx, dy] = [Math.cos(k * Math.PI / 90), Math.sin(k * Math.PI / 90)];
    let run = 0;
    for (let far = 0.15 * Math.min(width, height); ; far++) {
      const [x, y] = [x0 + dx * far, y0 + dy * far];
      if (x < 0 || y < 0 || x > width - 1 || y > height - 1) break;
      run = isGold(x, y) ? run + 1 : 0;
      if (run < 12) continue;
      points.push([x - dx * run, y - dy * run]);
      break;
    }
  }
  let circle;
  for (let round = 0; round < 4 && points.length > 20; round++) { // x² + y² = a x + b y + c, by least squares
    const m = [[0, 0, 0, 0], [0, 0, 0, 0], [0, 0, 0, 0]];
    for (const [x, y] of points) for (const [i, u] of [x, y, 1].entries()) [x, y, 1, x * x + y * y].forEach((v, j) => { m[i][j] += u * v; });
    for (let i = 0; i < 3; i++) for (let j = 0; j < 3; j++) if (i !== j) { const by = m[j][i] / m[i][i]; m[j] = m[j].map((v, n) => v - by * m[i][n]); }
    const [a, b, c] = m.map((row, i) => row[3] / row[i]), x = a / 2, y = b / 2;
    circle = { x, y, radius: Math.sqrt(c + x * x + y * y), points: points.length };
    points = points.filter((point) => Math.abs(Math.hypot(point[0] - x, point[1] - y) - circle.radius) < 0.06 * circle.radius);
  }
  return circle;
}

// ---- The photograph and the film ----
/** The edges around the ruby, which the photograph and the film both show */
async function edgesOf(png, box) {
  const { data, info: { width, height, channels } } = await sharp(png).removeAlpha().greyscale().extract(box).blur(1.2).raw().toBuffer({ resolveWithObject: true });
  const across = new Float32Array(width * height), down = new Float32Array(width * height), light = (i) => Math.log(4 + data[i * channels]);
  for (let y = 1; y < height - 1; y++) {
    for (let x = 1; x < width - 1; x++) {
      const i = y * width + x;
      across[i] = light(i + 1) - light(i - 1);
      down[i] = light(i + width) - light(i - width);
    }
  }
  return { across, down, width, height };
}
/** Where the edges of `b` fit those of `a` best, in pixels, and how well (1: the same) */
function shiftOf(a, b, reach = 5) {
  const likeness = new Map(), at = (dx, dy) => likeness.get(`${dx} ${dy}`) ?? 0;
  let best = [0, 0];
  for (let dy = -reach; dy <= reach; dy++) {
    for (let dx = -reach; dx <= reach; dx++) {
      let both = 0, own = 0, other = 0;
      for (let y = 2 * reach; y < a.height - 2 * reach; y++) {
        for (let x = 2 * reach; x < a.width - 2 * reach; x++) {
          const i = y * a.width + x, j = i + dy * a.width + dx;
          both += a.across[i] * b.across[j] + a.down[i] * b.down[j];
          own += a.across[i] ** 2 + a.down[i] ** 2;
          other += b.across[j] ** 2 + b.down[j] ** 2;
        }
      }
      likeness.set(`${dx} ${dy}`, both / Math.sqrt(own * other));
      if (at(dx, dy) > at(...best)) best = [dx, dy];
    }
  }
  // The top of a parabola through the best place and its neighbours
  const top = (before, middle, after) => (before - after) / (2 * (before - 2 * middle + after));
  const [dx, dy] = best, most = at(dx, dy);
  return { x: dx + top(at(dx - 1, dy), most, at(dx + 1, dy)), y: dy + top(at(dx, dy - 1), most, at(dx, dy + 1)), likeness: most };
}
/** Where the film takes the place of the photograph, one lies over the other. */
async function checkJoin(name, own) {
  const context = await browser.newContext(own), page = await open(context, { waits: true }), { width, height } = own.viewport;
  await start(page);
  await goTo(page, 1.4); // The photograph has gone to its place in the film, and both are there.
  const place = await page.evaluate((all) => {
    const { left, top, width: wide, height: high } = document.querySelector('.photo').getBoundingClientRect(), form = 'low' in document.documentElement.dataset ? 'low' : wide > high ? 'wide' : 'tall';
    return [left + all[form][0] * wide, top + all[form][1] * high];
  }, Object.fromEntries(Object.entries(PHOTOGRAPHS).map(([form, { ruby }]) => [form, ruby.place])));
  const only = async (shown, hidden, what) => {
    const style = await page.addStyleTag({ content: `${shown} { opacity: 1 !important } ${hidden} { opacity: 0 !important }` }), png = await pictureOf(page, `join-${name}-${what}`);
    await style.evaluate((element) => element.remove());
    return png;
  };
  const photograph = await only('.photo', '.screen', 'photograph'), film = await only('.screen', '.photo', 'film');
  const half = Math.min(width - place[0], height - place[1], place[1], width / 4, 150), box = { left: Math.round(place[0] - half), top: Math.round(place[1] - half), width: Math.round(2 * half), height: Math.round(2 * half) };
  const shift = shiftOf(await edgesOf(photograph, box), await edgesOf(film, box)), far = Math.hypot(shift.x, shift.y);
  // The light around the ruby, without the finest parts, which only the photograph has. Further out, a narrow window shows
  // the end of the film's picture, which goes over into the dark.
  const light = await differs(...await Promise.all([photograph, film].map((png) => sharp(png).extract(box).blur(8).png().toBuffer())));
  assert.ok(far <= JOIN.shift, `${name}: the film is ${far.toFixed(2)} px beside the photograph (${shift.x.toFixed(2)} across, ${shift.y.toFixed(2)} down), over ${JOIN.shift}`);
  assert.ok(shift.likeness >= JOIN.likeness, `${name}: the edges of the film are ${shift.likeness.toFixed(2)} like those of the photograph, under ${JOIN.likeness}`);
  assert.ok(light <= JOIN.light, `${name}: the light differs by ${light.toFixed(1)} of 255, over ${JOIN.light}`);
  // On its way there, the photograph covers the film: who stops there sees one engine. It is smaller at the end, and what
  // is beside it then is the film, not an edge in the dark.
  await goTo(page, 0.9);
  const twice = await differs(...await Promise.all([await pictureOf(page, `join-${name}-way`), await only('.photo', '.screen', 'way-photograph')].map((png) => sharp(png).extract(box).png().toBuffer())));
  assert.ok(twice < 0.5, `${name}: on the way of the photograph, the film is seen through it, by ${twice.toFixed(1)} of 255`);
  await goTo(page, 1.1);
  const [left, right] = await page.evaluate(() => { const { left, right } = document.querySelector('.photo').getBoundingClientRect(); return [left, innerWidth - right]; });
  const beside = [[0, Math.floor(left)], [Math.ceil(width - right), Math.floor(right)]].filter(([, wide]) => wide > 1);
  const both = beside.length ? [await pictureOf(page, `join-${name}-end`), await only('.screen', '.photo', 'end-film')] : [];
  for (const [from, wide] of beside) {
    const dark = await differs(...await Promise.all(both.map((png) => sharp(png).extract({ left: from, top: Math.round(height * 0.1), width: wide, height: Math.round(height * 0.45) }).png().toBuffer())));
    assert.ok(dark < 3, `${name}: ${wide} px beside the photograph differ from the film by ${dark.toFixed(1)} of 255: one sees its edge`);
  }
  notes.push(`${name} ${far.toFixed(2)} px from the photograph, light ${light.toFixed(1)}`);
  await context.close();
}

// ---- The way down and up ----
const PLACES = [6, 14.8, 28.2, 43, 57.2, 72, 90.6, 104, END];
async function checkWay(name, own) {
  const context = await browser.newContext(own), page = await open(context), down = [];
  await start(page);
  for (const time of PLACES) {
    await goTo(page, time, 4);
    assert.ok(Math.abs(await timeOf(page) - time) < 0.6, `${name}: the film rests at ${await timeOf(page)}, not at ${time}`);
    await isQuiet(page, `at rest at ${time} (${name})`, 400);
    down.push(await pictureOf(page, `${name}-${time}`));
  }
  let most = 0;
  const compare = async (png, i, way) => {
    const far = await differs(png, down[i]);
    if (far > SAME) fs.writeFileSync(path.join(options.out, `${name}-${PLACES[i]}-${way}.png`), png);
    assert.ok(far <= SAME, `${name}: ${PLACES[i]} is another picture on the way ${way} (${far.toFixed(2)} of 255, over ${SAME})`);
    most = Math.max(most, far);
  };
  // Two places that follow each other are not the same picture, or the film would stand still.
  for (let i = 1; i < down.length; i++) assert.ok(await differs(down[i], down[i - 1]) > 2, `${name}: the picture at ${PLACES[i]} is the one at ${PLACES[i - 1]}`);
  for (const [i, time] of [...PLACES.entries()].reverse()) {
    await goTo(page, time, 4);
    await compare(await pictureOf(page, `${name}-now`), i, 'up');
  }
  // From the top in one jump, on a page that has loaded nothing yet
  for (const i of [3, PLACES.length - 1]) {
    const fresh = await open(context);
    await goTo(fresh, PLACES[i]);
    await compare(await pictureOf(fresh, `${name}-now`), i, 'by a jump');
    await fresh.close();
  }
  notes.push(`${name} the same way down, up and by a jump (${most.toFixed(2)})`);
  await context.close();
}

// ---- The words over what is behind them ----
/**
 * When the words of a part are looked at: as soon as they are there, all the way, with the answer, with the button below
 * it, and before they go. passBy() comes as near as 0.45, so none of them is nearer to the moment at which the answer comes.
 */
function momentsOf(part) {
  const [, isThere, goes] = WORDS[part], [first, last] = [isThere + 0.5, Math.min(END, goes) - 0.2], count = Math.max(1, Math.ceil((last - first) / 2.2));
  const way = Array.from({ length: count + 1 }, (_, k) => first + (last - first) * k / count), [from, to] = ANSWERS[part] ?? [-9, -9];
  return [...way, ...(OFFERS[part] ? [OFFERS[part][1] + 0.5] : []), ...(READS[part] ? [READS[part][1] + 0.3] : [])].map((time) => Math.min(last, time > from - 0.5 && time < to + 0.5 ? to + 0.5 : time)).sort((a, b) => a - b).filter((time, i, all) => !i || time - all[i - 1] > 0.01);
}
/** Goes to a time, and waits until the film is about there with a picture of its own. */
async function passBy(page, time) {
  await page.evaluate((top) => scrollTo({ top, behavior: 'instant' }), Math.round(scroll.inverse(time) * page.viewportSize().height));
  await page.waitForFunction((at) => {
    const { film } = window.ngxHome;
    return Math.abs(film.goal - at) < 0.1 && Math.abs(film.time - film.goal) < 0.45 && film.shown !== 'near';
  }, time, { timeout: 15_000 });
}
async function checkWords(name, own) {
  const context = await browser.newContext(own), weak = [], count = {};
  let least = [Infinity];
  const read = async (page, lang, place, { without = '', withOther = false, light = 0.95 } = {}) => {
    const own = { least: light, without }, lines = (await page.evaluate(linesOf, { parts: '.part[data-shown] :is(.words, .handover, .more), .home-header', ...own })).map((line) => ({ ...line, lang }));
    if (withOther) {
      await page.evaluate(() => window.speak(true));
      lines.push(...(await page.evaluate(linesOf, { parts: '.part[data-shown] .words', ...own })).map((line) => ({ ...line, lang: 'en' })));
      await page.evaluate(() => window.speak(false));
    }
    // The words go, and what is behind them stays.
    const hidden = await page.addStyleTag({ content: 'body :not([data-paint], [data-paint] *) { color: transparent !important; text-decoration-color: transparent !important } .icon, .ring { visibility: hidden !important }' });
    const png = await page.screenshot();
    await hidden.evaluate((element) => element.remove());
    for (const line of lines) {
      const [found] = await contrasts(png, [line]);
      if (!found) continue; // outside the window
      if (found.contrast < CONTRAST) weak.push(`${found.contrast.toFixed(2)} for "${line.text}" at ${place}`);
      if (found.contrast < least[0]) least = [found.contrast, line.text, place];
      count[line.lang] = (count[line.lang] ?? 0) + 1;
    }
  };
  for (const lang of ['ja', 'en']) {
    const page = await open(context, { url: `${server.url}/${lang === 'en' ? '' : `${lang}/`}`, waits: true });
    await start(page);
    await page.addStyleTag({ content: '* { transition: none !important }' }); // Every color is the one of its place.
    await read(page, lang, 'the start');
    if (lang === LANG) {
      // The words of the other language stand at the same places over the same pictures.
      await page.evaluate(async (url) => {
        const WORDS_OF = '.part:not(.see, .hand) :is(h2, .large, .pill)', other = new DOMParser().parseFromString(await (await fetch(url)).text(), 'text/html');
        const theirs = [...other.querySelectorAll(WORDS_OF)].map(({ innerHTML }) => innerHTML), all = [...document.querySelectorAll(WORDS_OF)].map((element, i) => [element, element.innerHTML, theirs[i]]);
        window.speak = (isOther) => { for (const [element, own, others] of all) element.innerHTML = isOther ? others : own; };
      }, `${server.url}/`);
      for (const part of Object.keys(WORDS).slice(1, -1)) {
        for (const time of momentsOf(part)) {
          await passBy(page, time);
          assert.equal(await partOf(page), part, `${name}: the words at ${time}`);
          const without = !ANSWERS[part] || time > ANSWERS[part][1] ? '' : '.answer', lines = `.phrase${without && `:not(${without})`}`;
          assert.ok(await areWhole(page, `.part[data-words="${part}"] :is(h2, .large)`, lines), `${name}: a part of what ${part} says is dark at ${time.toFixed(1)}`);
          // While one reads the machine, the first line has stepped back, and can still be read.
          const isBack = READS[part] && time > READS[part][0] && time < ANSWERS[part][1];
          await read(page, lang, `${time.toFixed(1)}, ${part}`, { withOther: true, without, ...(isBack ? { light: 0.5 } : {}) });
        }
      }
      // Between the parts the header alone is there.
      for (const time of [18.4, 47.4, 73.4, 90.6, 104]) {
        await passBy(page, time);
        await read(page, lang, `${time}, between the parts`);
      }
    }
    await goTo(page, END);
    await read(page, lang, 'the end');
  }
  assert.ok(Math.min(...Object.values(count)) > 60, `${name}: ${JSON.stringify(count)} lines of words are measured`);
  assert.deepEqual(weak, [], `${name}: the contrast of these words with what is behind them is too low`);
  notes.push(`${name} contrast ${least[0].toFixed(1)}`);
  await context.close();
}

// ---- The play button ----
/** Seconds of the timetable that the film is away from its clock */
const lagOf = (page) => page.evaluate(() => [performance.now(), Number(document.documentElement.dataset.time)]);
async function runs(page, when, seconds = 0.9) {
  assert.deepEqual(await stateOf(page), { state: 'play', label: words.pause }, `${when}: the film runs`);
  const [from, a] = await lagOf(page);
  await page.waitForTimeout(seconds * 1000);
  const [to, b] = await lagOf(page), passed = play.inverse(b) - play.inverse(a), wanted = (to - from) / 1000;
  // The film never runs ahead. On a processor with other work it takes a little longer, because it does not leap over pictures.
  assert.ok(passed < wanted + 0.2 && passed > wanted * 0.6, `${when}: ${passed.toFixed(2)} seconds of the timetable in ${wanted.toFixed(2)}`);
  const { scroll: top } = await numbers(page), { height } = page.viewportSize(), now = await timeOf(page);
  assert.ok(Math.abs(scroll.at(top / height) - now) < 0.8, `${when}: the page is at ${scroll.at(top / height).toFixed(1)}, and the film at ${now}`);
}
/** The reader has taken over: the film stands where it was, but for how far the reader has gone, and the page with it. */
async function stops(page, when, before, most = 1) {
  await rests(page);
  assert.deepEqual(await stateOf(page), { state: 'idle', label: words.play }, `${when}: the film is stopped`);
  const now = await timeOf(page), { scroll: top } = await numbers(page);
  // Where one place dissolves into the next, nobody rests: both go on to the place before it (14.8) or after it (18.4). From
  // 16.3 on it is the later one, and `before` is the moment before the press.
  assert.ok(Math.abs(now - before) <= (before > 14.6 && before < 17.9 ? 2.6 : most), `${when}: the film goes from ${before} to ${now}`);
  // Who scrolls into that place by hand keeps the page there, and the film rests beside it.
  const place = scroll.at(top / page.viewportSize().height), isInHaze = place > 15.6 && place < 17.9;
  assert.ok(Math.abs(place - now) < (isInHaze ? 1.6 : 0.6), `${when} at ${before}: the page is at ${place.toFixed(2)}, and the film at ${now}`);
}
const STOPS = {
  'the round button': (page) => round(page).click(),
  'the wheel': (page) => page.mouse.wheel(0, 40),
  'a key': (page) => page.keyboard.press('ArrowDown'),
  'a press beside everything': async (page) => { await page.mouse.move(700, 300); await page.mouse.down(); await page.mouse.up(); },
  'a hidden tab': (page) => page.evaluate(() => {
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
    document.dispatchEvent(new Event('visibilitychange'));
    delete document.hidden;
  }),
};

// ---- What a reader does, and what can fail ----
/** The page has its parts below each other for this reason, and the reader is at the same scene. */
async function showsParts(page, reason, part) {
  await page.waitForFunction(() => !('film' in document.documentElement.dataset), null, { timeout: 20_000 }).catch(() => assert.fail(`the page does not show its parts: ${page.said.join(' / ')}`));
  assert.ok(page.said.some((line) => line.includes(reason)), `the page does not say "${reason}", but: ${page.said.join(' / ')}`);
  await rests(page);
  if (part) assert.equal(await partOf(page), part, 'the reader stays at the same scene');
  for (const panel of await page.locator('.panel').all()) {
    await panel.scrollIntoViewIfNeeded();
    await panel.locator('img').evaluate((image) => image.decode());
  }
  const styled = await page.evaluate(() => [...document.querySelectorAll('.photo, .part')].filter((element) => element.style.transform || element.style.opacity).map((element) => element.className));
  assert.deepEqual(styled, [], 'the film leaves its places behind');
  await isQuiet(page, 'on a page of parts');
}
const errorsOf = (page) => page.said.filter((line) => line.startsWith('error:'));
/** Waits until the card of this ask is open with its text, or no card and the browser has left its step. */
async function isOpen(page, name, when) {
  await page.waitForFunction((id) => {
    const card = document.querySelector('.card:popover-open');
    return id ? card?.id === id && history.state?.card === id : !card && !history.state?.card;
  }, name && `card-${name}`, { timeout: 3000 }).catch(() => assert.fail(`${when}: ${name ? `the card ${name} does not open` : 'the card does not close'}`));
  if (name === 'others') assert.equal(await page.locator('#card-others [data-open]').count(), LIST.length, `${when}: the list of all topics`);
  else if (name) assert.equal(await page.locator(`#card-${name} .ask-text`).textContent(), askText(LANG, name), `${when}: the text on the card`);
}
const inFilm = async (context, time, more) => { const page = await open(context, more); await start(page); await goTo(page, time, 3); return page; };
const CASES = {
  async 'the first screen comes without the film, and then come its first files'(context) {
    const page = await open(context, { waits: false }), runs = () => [...new Set(page.asked.flatMap((url) => BUNDLE.exec(url)?.[4] ?? []))].map(Number).sort((a, b) => a - b);
    // They come on their own, so that the first movement of a finger finds them, and the small ones as far as a flick goes. No more come for a reader who does nothing.
    await page.waitForFunction(() => window.draws > 0, null, { timeout: 15_000 });
    const files = await page.evaluate(() => performance.getEntriesByType('resource').map(({ name, startTime, responseEnd }) => ({ name, startTime, responseEnd })));
    const { responseEnd: photograph } = files.find(({ name }) => /\/see-/.test(name)), first = Math.min(...files.filter(({ name }) => BUNDLE.test(name)).map(({ startTime }) => startTime));
    assert.ok(first >= photograph, `a picture of the film is asked for ${Math.round(photograph - first)} ms before the photograph is there`);
    assert.ok(first - photograph < 1500, `the first pictures of the film are asked for only ${Math.round(first - photograph)} ms after the photograph is there`);
    await page.waitForTimeout(3000);
    assert.deepEqual(runs(), Array.from({ length: NET + 1 }, (_, n) => n), 'the bundles for a reader who does not go down');
    assert.deepEqual([...new Set(page.asked.flatMap((url) => { const [, , , size, run] = BUNDLE.exec(url) ?? []; return run > 2 ? [size] : []; }))], ['small'], 'the size of those after the first three');
    assert.deepEqual([...new Set(page.asked.flatMap((url) => (INDEX.exec(url) ?? BUNDLE.exec(url) ?? NAMES.exec(url))?.[1] ?? []))], ['pc'], 'a wide window loads the wide film only');
    assert.equal(new Set(page.asked.flatMap((url) => BUNDLE.exec(url)?.[2] ?? [])).size, 1, 'the bundles of one codec are loaded');
  },
  async 'the first screen waits until all pictures are there, and then none comes on the way'(context) {
    const page = await open(context, { holds: true, prepare: (tab) => limit(tab, 100, 10) }), { runs } = JSON.parse(fs.readFileSync(path.join(site, 'src/home-page/film/reel/pc.json'), 'utf8')), said = [];
    await page.mouse.move(700, 450);
    for (let now; (now = await waiting(page)).isWaiting; await page.waitForTimeout(50)) {
      assert.ok(now.high <= PC.viewport.height && !now.scrolled, `one can scroll while the pictures come: the page has ${now.high} px, and is at ${now.scrolled}`);
      assert.match(now.name, /^\d+%$/, 'what the button says');
      said.push(parseInt(now.name, 10));
      if (said.length % 5 === 0) await page.mouse.wheel(0, 300);
      await page.keyboard.press('Tab');
      assert.ok(await page.evaluate(() => !document.activeElement.closest('.part:not(.see)')), 'the Tab key leads to a part that one cannot get to yet');
    }
    assert.ok(said.length > 5 && said.some((count) => count > 15 && count < 85) && said.every((count, i) => !i || count >= said[i - 1]), `the button has said ${said.join(', ')}`);
    assert.match((await waiting(page)).name, /40/, 'what the button says afterwards');
    const files = () => page.asked.filter((url) => BUNDLE.test(url)), there = new Set(files().map((url) => BUNDLE.exec(url)[4])), before = files().length;
    assert.equal(there.size, runs.length, 'the way is open before all pictures are there');
    for (const time of [20, 45, 70, 95, END]) {
      await goTo(page, time, 3);
      assert.match(await page.evaluate(() => window.ngxHome.film.shown), /full|fine/, `the picture at ${time}`);
    }
    assert.deepEqual(files().slice(before), [], 'pictures have come on the way');
  },
  async 'a fast line from a far server gets the largest pictures from the first one on'(context) {
    await context.close();
    for (const [size, largest] of [[{ viewport: { width: 1512, height: 860 }, deviceScaleFactor: 2 }, 'fine'], [{ viewport: { width: 402, height: 690 }, deviceScaleFactor: 3 }, 'fine'], [PHONE, 'full']]) {
      const other = await browser.newContext(size), got = new Set(), { runs } = JSON.parse(fs.readFileSync(path.join(site, `src/home-page/film/reel/${size.viewport.width < size.viewport.height ? 'phone' : 'pc'}.json`), 'utf8'));
      const page = await open(other, { holds: true, prepare: async (tab) => {
        tab.on('requestfinished', (request) => { const found = BUNDLE.exec(request.url()); if (found) got.add(found[4]); });
        await limit(tab, 300, 120);
      } });
      await page.waitForFunction(() => document.documentElement.dataset.loading !== '', null, { timeout: 25_000 });
      assert.equal(got.size, runs.length, `${size.viewport.width} x ${size.viewport.height} px: so many files have come when the way opens`);
      const sizes = page.asked.filter((url) => BUNDLE.test(url)).map((url) => /-(small|full|fine)-/.exec(url)[1]);
      assert.ok(sizes.every((one) => one === largest), `${size.viewport.width} x ${size.viewport.height} px: the pictures come in these sizes: ${sizes.join(', ')}`);
      await other.close();
    }
  },
  async 'whoever presses the button while the pictures come gets the run when they are there'(context) {
    // The scripts of the page come late: the button is there before them, and a press on it counts.
    const press = async (tab) => { const { x, y, width, height } = await tab.evaluate(() => document.querySelector('.watch').getBoundingClientRect().toJSON()); await tab.mouse.click(x + width / 2, y + height / 2); };
    const page = await open(context, { holds: true, prepare: (tab) => tab.route(/\/page\.[^/]*\.js$/, async (route) => { await press(tab); await limit(tab, 60, 10); await route.continue(); }) }), isRunning = () => page.evaluate(() => Boolean(window.ngxHome.film?.isRunning));
    assert.ok((await waiting(page)).isWaiting && !(await isRunning()), 'the run begins before the pictures are there');
    await page.waitForFunction(() => window.ngxHome.film?.isRunning, null, { timeout: 20_000 }).catch(() => assert.fail('no run begins'));
    assert.equal((await waiting(page)).isWaiting, false, 'the first screen still waits');
    await page.waitForFunction(() => Number(document.documentElement.dataset.time) > 3, null, { timeout: 8000 }).catch(() => assert.fail('the run does not go on'));
  },
  async 'the way opens when the graphics processor is ready, also after a slow decoder, and not behind a card'(context) {
    // The decoder gives its pictures when the look says so, long after all files are there.
    const slow = (tab) => tab.addInitScript(() => {
      const Own = window.VideoDecoder, held = [];
      let isHeld = true;
      window.release = () => { isHeld = false; for (const give of held.splice(0)) give(); };
      window.VideoDecoder = class extends Own { constructor({ output, error }) { super({ output: (frame) => (isHeld ? held.push(() => output(frame)) : output(frame)), error }); } };
      window.opened = null;
      requestAnimationFrame(function look() {
        if (document.documentElement?.dataset.loading === 'over') window.opened = window.made;
        else requestAnimationFrame(look);
      });
    });
    const page = await open(context, { holds: true, prepare: async (tab) => { await noteNew(tab); await slow(tab); } }), isRunning = () => page.evaluate(() => Boolean(window.ngxHome.film?.isRunning));
    await page.locator('.watch').click();
    await page.waitForFunction(() => getComputedStyle(document.querySelector('.watch')).getPropertyValue('--percent') >= 98, null, { timeout: 10_000 }).catch(() => assert.fail('the files do not come'));
    await page.locator('.home-header .pill').click(); // The reader looks at the topics meanwhile.
    await page.locator('#card-others').waitFor();
    assert.equal((await waiting(page)).isWaiting, true, 'the way is open before one picture has been taken apart');
    await page.evaluate(() => window.release());
    await page.waitForFunction(() => window.opened !== null, null, { timeout: 10_000 }).catch(() => assert.fail('the first screen still waits'));
    await page.waitForTimeout(1200);
    const { opened, made } = await page.evaluate(() => ({ opened: window.opened, made: window.made }));
    assert.ok(opened >= 4 * 18, `the graphics processor has the memory for ${Math.floor(opened / 4)} pictures when the way opens, under 18`);
    assert.equal(opened, made, 'the way is open before the graphics processor has all of its memory');
    assert.equal(await isRunning(), false, 'the page goes on by itself behind a card');
    await page.keyboard.press('Escape');
    await page.waitForFunction(() => window.ngxHome.film.isRunning, null, { timeout: 5000 }).catch(() => assert.fail('the run does not begin when the card is closed'));
  },
  async 'a window that is turned while the pictures come waits for its own ones'() {
    const context = await browser.newContext({ viewport: { width: 1024, height: 1366 } });
    try {
      // The list of the wide pictures comes late, when all of the tall ones are there.
      const late = (tab) => tab.route((url) => /\/pc\.[^/]*\.json$/.test(url.pathname), async (route) => {
        for (let i = 0; i < 300 && files('phone') < tall.length; i++) await sleep(20);
        await sleep(600);
        await route.continue().catch(() => {}); // The look may have ended.
      });
      const page = await open(context, { holds: true, prepare: async (tab) => { await limit(tab, 200, 10); await late(tab); } }), [{ runs }, { runs: tall }] = ['pc', 'phone'].map((form) => JSON.parse(fs.readFileSync(path.join(site, `src/home-page/film/reel/${form}.json`), 'utf8')));
      const files = (form) => new Set(page.asked.map((url) => BUNDLE.exec(url)).filter((found) => found?.[1] === form).map((found) => found[4])).size;
      for (let i = 0; i < 200 && files('phone') < 20; i++) await page.waitForTimeout(20);
      assert.ok((await waiting(page)).isWaiting && files('phone') >= 20, 'the pictures of the tall window do not come');
      await page.setViewportSize({ width: 1366, height: 1024 });
      await page.waitForFunction(() => document.documentElement.dataset.loading !== '', null, { timeout: 20_000 }).catch(() => assert.fail('the first screen still waits'));
      assert.equal(files('pc'), runs.length, 'the way is open before the pictures of the wide window are there');
    } finally { await context.close(); }
  },
  async 'a window that is turned there and back keeps its film when what it needed first comes later'() {
    const context = await browser.newContext({ viewport: { width: 1024, height: 1366 } });
    try {
      let isTurned = false;
      const held = [];
      const page = await open(context, { prepare: (tab) => tab.route((url) => /\/phone\.[^/]*\.json$/.test(url.pathname), (route) => (isTurned ? route.continue() : held.push(route))) });
      for (let i = 0; i < 100 && !held.length; i++) await page.waitForTimeout(50);
      await page.waitForTimeout(500);
      await page.setViewportSize({ width: 1366, height: 1024 });
      await page.waitForTimeout(300);
      isTurned = true;
      await page.setViewportSize({ width: 1024, height: 1366 });
      await page.waitForFunction(() => window.ngxHome.film?.film?.form === 'phone', null, { timeout: 15_000 }).catch(() => assert.fail(`the film of the tall window does not come; ${held.length} requests are held`));
      await page.evaluate(() => { window.own = window.ngxHome.film.film.reel; });
      for (const route of held) await route.continue().catch(() => {});
      await page.waitForTimeout(1500);
      assert.ok(await page.evaluate(() => 'film' in document.documentElement.dataset && window.ngxHome.film.film.reel === window.own), 'the pictures that are there go, and all of them come once more');
    } finally { await context.close(); }
  },
  async 'nothing on the first screen moves when all pictures are there'(context) {
    await context.close();
    // The browser of the other looks hides its scrollbar. On most computers it takes its place from the page.
    const own = await chromium.launch({ args: [...GRAPHICS, '--disable-features=OverlayScrollbar'], ignoreDefaultArgs: ['--hide-scrollbars'] });
    try {
      await Promise.all(['en', 'ja'].flatMap((lang) => [view(1280, 900), view(1536, 730, 1.25)].map(async (size) => {
        const page = await open(await own.newContext(size), { url: lang === LANG ? home : `${server.url}/`, holds: true, prepare: (tab) => tab.addInitScript(() => {
          window.places = [];
          let before = '';
          (function look() {
            const now = performance.getEntriesByName('first-paint').length ? [...document.querySelectorAll('.home-header a, .see :is(.phrase, .watch, .schemes, .scroll)')].map((element) => {
              const { left, top, width, height } = element.getBoundingClientRect();
              return [left, top, width, height].map((n) => n.toFixed(2)).join(' ');
            }).join(' | ') : '';
            if (now !== before) window.places.push(now);
            before = now;
            if (now) (window.seen ??= new Set()).add('loading' in document.documentElement.dataset);
            requestAnimationFrame(look);
          })();
        }) });
        await page.waitForFunction(() => window.ngxHome.film?.film && !('loading' in document.documentElement.dataset), null, { timeout: 40_000 });
        await page.waitForTimeout(500);
        const { places, seen, bar } = await page.evaluate(() => ({ places: window.places, seen: window.seen.size, bar: innerWidth - document.documentElement.clientWidth })), what = `${lang}, ${size.viewport.width} x ${size.viewport.height}`;
        assert.ok(bar > 0, `${what}: the scrollbar of this browser takes no place, so that this look says nothing`);
        assert.equal(seen, 2, `${what}: the first screen was not seen both while the pictures came and after that`);
        assert.equal(places.length, 1, `${what}: the words of the first screen move: ${places.join(' → ')}`);
        assert.deepEqual(errorsOf(page), []);
      })));
    } finally {
      await own.close();
    }
  },
  async 'the first screen does not wait for ever, and not for whoever goes elsewhere'(context) {
    const opens = async (page, ms) => { const from = Date.now(); await page.waitForFunction(() => document.documentElement.dataset.loading !== '', null, { timeout: ms }).catch(() => assert.fail(`the first screen still waits after ${ms} ms`)); return Date.now() - from; };
    await Promise.all([
      (async () => { // On a slow line it takes the smaller pictures, and the larger ones come on the way.
        const page = await open(context, { holds: true, prepare: (tab) => limit(tab, 5, 50) });
        await opens(page, 13_000);
        await goTo(page, 45);
        await page.waitForFunction(() => /full|fine/.test(window.ngxHome.film.shown), null, { timeout: 8000 }).catch(() => assert.fail('the larger pictures do not come on the way'));
      })(),
      (async () => { // One of the files never comes.
        const page = await open(context, { holds: true, prepare: (tab) => tab.route((url) => /-(small|full|fine)-50\./.test(url.pathname), () => {}) });
        const took = await opens(page, 15_000);
        assert.ok(took > 8000, `it has waited ${took} ms for a file that does not come`);
        await goTo(page, 30);
        assert.match(await page.evaluate(() => window.ngxHome.film.shown), /full|fine/);
      })(),
      (async () => { // Without the film, and in a window that is too low for it, the parts are there at once.
        const page = await open(context, { holds: true, prepare: (tab) => tab.route((url) => INDEX.test(url.pathname), (route) => route.abort()) });
        await opens(page, 8000);
        assert.equal(await isFilm(page), false);
        const other = await open(context, { holds: true, prepare: (tab) => limit(tab, 5, 50) });
        assert.ok((await waiting(other)).isWaiting);
        await other.setViewportSize({ width: 1440, height: 480 });
        await opens(other, 5000);
        assert.ok((await waiting(other)).high > 2000, 'the parts cannot be scrolled to');
      })(),
      (async () => { // Whoever loads the page again on the way goes on from there, and waits at its start only.
        const page = await open(context, { holds: true });
        await opens(page, 15_000);
        await goTo(page, 45);
        await page.reload();
        assert.equal((await waiting(page)).isWaiting, false, 'it waits on the way');
        await page.waitForFunction(() => Math.abs(Number(document.documentElement.dataset.time) - 45) < 2, null, { timeout: 10_000 }).catch(() => assert.fail('the page does not go back to where it was'));
        await page.evaluate(() => scrollTo({ top: 0, behavior: 'instant' }));
        await page.waitForTimeout(600);
        await page.reload();
        assert.equal((await waiting(page)).isWaiting, true, 'it does not wait when it is loaded again at its start');
        const asks = await open(context, { holds: true, url: `${home}#agent` });
        assert.equal((await waiting(asks)).isWaiting, false, 'a link to the asks waits for the pictures');
      })(),
    ]);
  },
  async 'between the title and the next words, it stays dark where they stand'(context) {
    await context.close();
    const other = await browser.newContext(PHONE), page = await inFilm(other, 1), { width, height } = PHONE.viewport;
    // The floor shows the ruby once more here. The page stands still between two of its places only while the reader goes on, here by a pixel.
    const { top, bottom } = await page.evaluate(() => { const { top, bottom } = document.querySelector('.scene .words').getBoundingClientRect(); return { top, bottom }; });
    for (const time of [2.4, 2.9]) {
      await page.evaluate((y) => {
        clearInterval(window.finger);
        let turn = 0;
        window.finger = setInterval(() => scrollTo({ top: y + (turn++ % 2), behavior: 'instant' }), 40);
      }, Math.round(scroll.inverse(time) * height));
      await page.waitForFunction((at) => Math.abs(window.ngxHome.film.time - at) < 0.05 && window.ngxHome.film.shown !== 'near', time, { timeout: 8000 });
      const { channels } = await sharp(await page.screenshot({ clip: { x: 0, y: Math.floor(top), width, height: Math.ceil(bottom - top) } })).blur(3).stats(), most = Math.max(...channels.map(({ max }) => max));
      assert.ok(most < 90, `at ${time} the light where the words stand is up to ${most} of 255`);
    }
    await other.close();
  },
  async 'the pictures of the way come from their own host, and from that of the page when it does not send them'() {
    const cors = { 'access-control-allow-origin': '*' }, isOf = (url) => BUNDLE.test(url) || /-machine\./.test(url), fileOf = (request) => fs.readFileSync(path.join(options.dist, new URL(request.url, 'http://host').pathname));
    const ANSWERS_OF = {
      'has them': (request, response) => response.writeHead(200, cors).end(fileOf(request)),
      'does not have them': (request, response) => response.writeHead(404, cors).end(),
      'sends something else': (request, response) => response.writeHead(200, { ...cors, 'content-type': 'text/html' }).end('<!doctype html><p>Soon again'),
      'never answers': () => {},
      'stops in the middle of a file': (request, response) => { const bytes = fileOf(request); response.writeHead(200, { ...cors, 'content-length': bytes.length }).write(bytes.subarray(0, bytes.length / 2)); },
      'is not there': null,
    };
    await Promise.all(Object.entries(ANSWERS_OF).map(async ([what, answer]) => {
      const waiting = new Set(), media = http.createServer((request, response) => { waiting.add(response); response.on('close', () => waiting.delete(response)); answer(request, response); });
      await new Promise((resolve) => { media.listen(0, '127.0.0.1', resolve); });
      const host = `http://127.0.0.1:${media.address().port}`;
      if (!answer) await new Promise((resolve) => { media.close(resolve); });
      const own = await browser.newContext(PC), prepare = (tab) => tab.addInitScript((name) => { window.ngxMedia = name; }, host), page = await open(own, { prepare }), hosts = () => [...new Set(page.asked.filter(isOf).map((url) => new URL(url).origin))];
      try {
        await start(page);
        await goTo(page, 21);
        assert.deepEqual(hosts(), what === 'has them' ? [host] : [host, new URL(server.url).origin], `where the pictures come from when their host ${what}`);
        if (what === 'has them') { // This host does not say how much it has sent (Timing-Allow-Origin), and the gauge counts it.
          const other = await open(own, { url: `${home}#gauge`, prepare, waits: true });
          await start(other);
          await other.waitForTimeout(3000);
          const sent = [...new Set(other.asked)].filter((url) => url.startsWith(host)).reduce((sum, url) => sum + fs.statSync(path.join(options.dist, new URL(url).pathname)).size, 0) / 1e6;
          assert.ok(sent > 0.5, `${sent.toFixed(1)} MB come from the host`);
          await other.waitForFunction((least) => Number(/([\d.]+) MB/.exec(document.querySelector('body > pre')?.textContent)?.[1]) >= least, 0.9 * sent, { timeout: 8000 }).catch(async () => assert.fail(`the gauge does not count the ${sent.toFixed(1)} MB of the film: ${await other.locator('body > pre').textContent()}`));
          return;
        }
        assert.ok(page.asked.filter((url) => url.startsWith(host)).length <= 3, `the page goes on asking a host that ${what}`);
        assert.equal(waiting.size, 0, `the page still waits for a host that ${what}`);
      } catch (error) {
        throw new Error(`a host that ${what}: ${error.message}`);
      } finally {
        await own.close();
        media.closeAllConnections();
        media.close();
      }
    }));
  },
  async 'the gauge says what the device does with the page, for who asks for it only'(context) {
    const page = await open(context, { url: `${home}#gauge` }), said = () => page.locator('body > pre').textContent();
    await page.waitForFunction(() => /full/.test(document.querySelector('body > pre')?.textContent ?? ''), null, { timeout: 15_000 }).catch(() => assert.fail('the gauge does not come'));
    const { width, height } = PC.viewport, { drawn } = await page.evaluate(() => { const { width: wide, height: high } = document.querySelector('.screen'); return { drawn: `${wide} x ${high}` }; });
    for (const what of [`${width} x ${height}`, drawn, 'MB']) assert.ok((await said()).includes(what), `the gauge does not say ${what}: ${await said()}`);
    const film = page.asked.filter((url) => BUNDLE.test(url)).map((url) => fs.statSync(path.join(options.dist, new URL(url).pathname)).size), loaded = Number(/([\d.]+) MB/.exec(await said())[1]);
    assert.ok(loaded > 0.8 * Math.max(...film) / 1e6, `the gauge says ${loaded} MB, without the files of the film`);
    const all = [...new Set(page.asked)].map((url) => path.join(options.dist, new URL(url).pathname)).filter((file) => fs.existsSync(file) && fs.statSync(file).isFile()).reduce((sum, file) => sum + fs.statSync(file).size, 0) / 1e6;
    assert.ok(loaded < all + 0.3, `the gauge says ${loaded} MB, and all files that the page has asked for have ${all.toFixed(1)} MB: it counts some of them twice`);
    const other = await open(context, { waits: true });
    assert.ok(!other.asked.some((url) => /\/gauge\./.test(url)), 'every reader loads the gauge');
    // Where nothing moves, it says why.
    const calm = await browser.newContext({ ...PC, reducedMotion: 'reduce' }), still = await open(calm, { url: `${home}#gauge` });
    const says = (tab, words) => tab.waitForFunction((text) => document.querySelector('body > pre')?.textContent.includes(text), words, { timeout: 15_000 }).catch(async () => assert.fail(`the gauge does not say "${words}": ${await tab.locator('body > pre').textContent().catch(() => 'it is not there')}`));
    await says(still, 'less motion');
    await calm.close();
    for (const [words, own, prepare] of [
      ['not high enough', view(844, 390)],
      ['no WebGL 2', PHONE, (tab) => tab.addInitScript(() => { delete window.WebGL2RenderingContext; const { getContext } = HTMLCanvasElement.prototype; HTMLCanvasElement.prototype.getContext = function (kind, ...more) { return kind === 'webgl2' ? null : getContext.call(this, kind, ...more); }; })],
      ['Edge 143', { ...PC, userAgent: 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36 EdgA/143.0.0.0' }],
    ]) {
      const one = await browser.newContext(own), tab = await one.newPage();
      await prepare?.(tab);
      await tab.goto(`${home}#gauge`);
      await says(tab, words);
      const { right, width: wide } = await tab.locator('body > pre').evaluate((element) => ({ right: element.getBoundingClientRect().right, width: innerWidth }));
      assert.ok(right <= wide, `the gauge goes beyond the window, to ${right.toFixed(0)} of ${wide} px`);
      await one.close();
    }
  },
  async 'the measurement has all files first, and then goes on by itself, for who asks for it only'(context) {
    const page = await open(context, { url: `${home}#measure` }), says = (words, ms) => page.waitForFunction((text) => document.querySelector('#measure')?.textContent.includes(text), words, { timeout: ms }).catch(async () => assert.fail(`the measurement does not say "${words}": ${await page.locator('#measure').textContent()}`));
    await says('画面に1回触れると', 40_000);
    const asked = page.asked.filter((url) => BUNDLE.test(url)).length, { runs } = JSON.parse(fs.readFileSync(path.join(site, 'src/home-page/film/reel/pc.json'), 'utf8'));
    assert.ok(asked >= runs.length, `it has asked for ${asked} files, and there are ${runs.length} on the way`);
    await page.mouse.click(200, 400);
    for (const n of [1, 2, 3]) {
      await says(`${n}/3`, 10_000);
      await page.waitForFunction(() => { const time = Number(document.documentElement.dataset.time); return time > 8 && time < 30; }, null, { timeout: 15_000 }).catch(() => assert.fail(`run ${n}: nothing goes on by itself`));
      assert.equal(page.asked.filter((url) => BUNDLE.test(url)).length, asked, 'a file has come while it measures');
      await page.mouse.wheel(0, 10); // Whoever touches it ends the run, and the next one begins.
    }
    await says('おわり', 10_000);
    const table = await page.locator('#measure').textContent();
    assert.equal(table.match(/^[.\d+]+$/gm)?.length, 3, `the table has no line for each run: ${table}`);
    const other = await open(context, { waits: true });
    assert.ok(!other.asked.some((url) => /\/measure\./.test(url)), 'every reader loads the measurement');
  },
  async 'a jump to a scene loads what is there, and not what is passed'(context) {
    const page = await open(context, { prepare: (tab) => limit(tab, 10, 50) }), { times, runs } = JSON.parse(fs.readFileSync(path.join(site, 'src/home-page/film/reel/pc.json'), 'utf8'));
    await start(page);
    await page.waitForTimeout(1500);
    const { height } = PC.viewport, before = page.asked.length, top = Math.round(scroll.inverse(42) * height), at = scroll.at(top / height);
    const nearest = times.reduce((best, time, i) => (Math.abs(time - at) < Math.abs(times[best] - at) ? i : best), 0), there = runs.findLastIndex((first) => first <= nearest); // the bundle of the picture that is nearest
    await page.evaluate((top) => scrollTo({ top, behavior: 'instant' }), top);
    await page.waitForFunction(() => Number(document.documentElement.dataset.time) > 41 && window.ngxHome.film.shown !== 'near', null, { timeout: 4000 }).catch(() => assert.fail('the picture of the scene does not come in four seconds'));
    const asked = [...new Set(page.asked.slice(before).flatMap((url) => BUNDLE.exec(url)?.[4] ?? []).map(Number))];
    // First those of the scene. The film goes the last part of the way as it goes for who scrolls (LEAP in film/player.js).
    assert.ok(asked[0] === there && asked.every((run) => run >= there - 9), `a jump to the bundle ${there} loads ${asked.join(', ')}`);
    notes.push(`a jump asks for ${asked.length} bundles`);
  },
  async 'the pictures keep up with the reader on every line'(context) {
    await Promise.all([[1.6, 150, 0.12, 0], [50, 30, 0.03, 0.9]].map(async ([mbit, latency, near, full]) => {
      const page = await open(context, { prepare: (tab) => limit(tab, mbit, latency) });
      await start(page);
      await page.waitForTimeout(3000); // The reader looks at the first screen.
      // As with a wheel, at a speed at which the whole film takes half a minute, and through a third of it
      const got = await page.evaluate(([windows, end]) => new Promise((resolve) => {
        const from = performance.now(), found = {};
        const step = setInterval(() => {
          const share = (performance.now() - from) / 30_000;
          scrollTo({ top: share * windows * innerHeight, behavior: 'instant' });
          const { shown } = window.ngxHome.film;
          found[shown] = (found[shown] ?? 0) + 1;
          if (share < end) return;
          clearInterval(step);
          const all = Object.values(found).reduce((a, b) => a + b);
          resolve(Object.fromEntries(Object.entries(found).map(([name, count]) => [name, count / all])));
        }, 40);
      }), [WINDOWS, 1 / 3]);
      const [missing, whole] = [got.near ?? 0, (got.full ?? 0) + (got.sharp ?? 0)].map((share) => Math.round(100 * share));
      assert.ok(missing <= 100 * near, `at ${mbit} Mbit/s, for ${missing} % of the time the picture of the moment is not there`);
      assert.ok(whole >= 100 * full, `at ${mbit} Mbit/s, the full pictures are there for ${whole} % of the time only`);
      notes.push(`at ${mbit} Mbit/s ${missing} % without the picture of the moment and ${whole} % full`);
    }));
  },
  async 'a run that is stopped where one place dissolves into the next goes on to a clear one, and the page with it'(context) {
    for (const [from, at, to] of [[13, 15.8, 14.8], [15, 16.8, 18.4]]) {
      const page = await inFilm(context, from);
      await rests(page);
      await round(page).click();
      // The press comes in the frame of that moment: at 16.3, a fifth of a second later, the way on leads to the other side.
      await page.evaluate((time) => new Promise((resolve) => {
        const look = () => {
          if (window.ngxHome.film.time <= time) return requestAnimationFrame(look);
          document.querySelector('.rounds [data-run]').click();
          resolve();
        };
        look();
      }), at);
      await rests(page);
      assert.ok(Math.abs(await timeOf(page) - to) < 0.03, `a run from ${from} that is stopped at ${at} rests at ${await timeOf(page)}, not at ${to}`); // The scroll position has whole pixels.
      assert.ok(Math.abs(scroll.at((await numbers(page)).scroll / PC.viewport.height) - to) < 0.1, 'the page is not where the film is');
      await round(page).click();
      await runs(page, `on from ${to}`);
      await page.close();
    }
  },
  async 'between two pictures, an edge is there once'(context) {
    const page = await inFilm(context, 7.4), { times } = JSON.parse(fs.readFileSync(path.join(site, 'src/home-page/film/reel/pc.json'), 'utf8'));
    /** How strong the edges are at a moment. Between two of its places the film stands still only while the reader goes on, here by a pixel. */
    const edgesAt = async (time) => {
      await page.evaluate((top) => {
        clearInterval(window.finger);
        let turn = 0;
        window.finger = setInterval(() => scrollTo({ top: top + (turn++ % 2), behavior: 'instant' }), 40);
      }, Math.round(scroll.inverse(time) * PC.viewport.height));
      await page.waitForFunction((at) => Math.abs(window.ngxHome.film.time - at) < 0.008 && ['full', 'fine'].includes(window.ngxHome.film.shown), time, { timeout: 8000 }).catch(() => assert.fail(`the film does not come to ${time.toFixed(2)} in full`));
      await page.waitForTimeout(200);
      const gray = await sharp(await page.screenshot({ clip: { x: 500, y: 120, width: 900, height: 680 } })).greyscale().blur(0.6).png().toBuffer();
      const lines = await sharp(gray).convolve({ width: 3, height: 3, kernel: [0, -1, 0, -1, 4, -1, 0, -1, 0], offset: 128 }).png().toBuffer();
      return (await sharp(lines).stats()).channels[0].stdev;
    };
    // The camera goes fast here, so that each of these pictures lies far beside the next one.
    for (const moment of [7.56, 98.88]) {
      const i = times.findLastIndex((time) => time <= moment), at = (share) => edgesAt(mix(times[i], times[i + 1], share));
      const first = await at(0), early = await at(0.25), middle = await at(0.5), late = await at(0.75), last = await at(1);
      const shares = [early, middle, late].map((edges) => edges / ((first + last) / 2));
      [0.93, 0.92, 0.93].forEach((least, n) => assert.ok(shares[n] >= least, `between ${times[i]} and ${times[i + 1]} the edges are ${shares.map((share) => share.toFixed(2)).join(', ')} as strong as those of the pictures, less than ${least}`));
      notes.push(`edges between two pictures ${shares.map((share) => share.toFixed(2)).join(', ')}`);
    }
  },
  async 'a quick finger on a fast line finds a picture nearly everywhere, small ones from a far server only, and rests at the right one'(context) {
    for (const [wait, most] of [[300, 0.15], [15, 0.05]]) {
      // The server needs so many ms until it starts to answer. A latency of the browser's own would hold up the end of an answer, as a slow line does.
      const page = await open(context, { prepare: (tab) => tab.route(BUNDLE, async (route) => { await new Promise((resolve) => { setTimeout(resolve, wait); }); await route.continue(); }) });
      await start(page);
      await page.waitForTimeout(2500); // The reader looks at the first screen.
      const got = await page.evaluate(([to, time]) => new Promise((resolve) => {
        const seen = new Set(), from = performance.now();
        let rightAt = 0, before = 0, moved = 0, late = 0;
        const step = () => {
          const passed = performance.now() - from, { film } = window.ngxHome;
          if (passed < time) scrollTo({ top: to * (1 - (1 - passed / time) ** 3), behavior: 'instant' }); // as after a movement of a finger
          seen.add(film.shown);
          if (film.time !== before) {
            moved++;
            if (film.shown === 'near') late++;
            before = film.time;
          }
          if (!rightAt && passed > time && film.time === film.goal && ['full', 'fine'].includes(film.shown)) rightAt = passed - time;
          if (passed < time + 4000) requestAnimationFrame(step);
          else resolve({ seen: [...seen], rests: film.time, rightAt, late: late / moved });
        };
        step();
      }), [scroll.inverse(16.9) * PC.viewport.height, 900]);
      assert.ok(wait > 100 || !got.seen.includes('small'), `the pictures on the way are ${got.seen.join(', ')}, from a server that answers after ${wait} ms`);
      assert.ok(got.late <= most, `${(100 * got.late).toFixed(0)} % of the frames that move have no picture of their moment, from a server that answers after ${wait} ms`);
      assert.equal(got.rests, 18.4, 'the reader rests where one place dissolves into the next');
      assert.ok(got.rightAt > 0 && got.rightAt < 2500, `the picture of the place comes ${Math.round(got.rightAt)} ms after the movement`);
      notes.push(`${(100 * got.late).toFixed(0)} % without their picture and the right one after ${(got.rightAt / 1000).toFixed(1)} s in a quick movement, from a server that answers after ${wait} ms`);
      await page.close();
    }
  },
  async 'a line that the browser has seen as slow gets the small pictures, and that of a mobile network the same as others'(context) {
    for (const [connection, size] of [[{ type: 'cellular', effectiveType: '3g', saveData: false }, 'small'], [{ type: 'cellular', effectiveType: '4g', saveData: false }, 'full']]) {
      const page = await open(context, { prepare: (tab) => tab.addInitScript((value) => { Object.defineProperty(Navigator.prototype, 'connection', { configurable: true, get: () => value }); }, connection) });
      await start(page);
      for (const time of [21, 42]) {
        await page.evaluate((top) => scrollTo({ top, behavior: 'instant' }), Math.round(scroll.inverse(time) * PC.viewport.height));
        await page.waitForFunction((at) => Math.abs(Number(document.documentElement.dataset.time) - at) < 0.6 && window.ngxHome.film.shown !== 'near', time, { timeout: 5000 });
        await page.waitForTimeout(1200);
      }
      const sizes = new Set(page.asked.flatMap((url) => BUNDLE.exec(url)?.[3] ?? []));
      assert.ok(sizes.has(size) && (size !== 'small' || sizes.size === 1), `the bundles for ${JSON.stringify(connection)} are ${[...sizes].join(', ')}`);
      await page.close();
    }
  },
  async 'a screen with many pixels gets the largest pictures, and all of its pixels'(context) {
    await context.close();
    for (const [name, own] of Object.entries({ '3840 x 2160': view(1920, 1080, 2), 'a tablet': view(1032, 1376, 2), 'a phone': view(402, 874, 3) })) {
      const other = await browser.newContext(own), page = await open(other, { holds: true }), { width, height } = own.viewport;
      await page.waitForFunction(() => !('loading' in document.documentElement.dataset), null, { timeout: 30_000 });
      await goTo(page, BETWEEN); // where the film itself is seen
      const [shown, ...size] = await page.evaluate(() => { const { width, height } = document.querySelector('canvas.screen'); return [window.ngxHome.film.shown, width, height]; });
      const best = sizeFor(width * 20 <= height * 17 ? 'phone' : 'pc', width, height, own.deviceScaleFactor);
      assert.deepEqual([shown, ...size], [best, width * own.deviceScaleFactor, height * own.deviceScaleFactor], `the picture on ${name}, and the pixels of the canvas`);
      const smaller = page.asked.flatMap((url) => { const [, , , size, run] = BUNDLE.exec(url) ?? []; return size && size !== best ? [`${size} ${run}`] : []; });
      assert.deepEqual(smaller, [], `${name} loads smaller pictures as well as the ${best} ones`);
      assert.deepEqual(errorsOf(page), []);
      await other.close();
    }
  },
  async 'a device that is too slow for its many pixels gets fewer, and one that something else holds up all of them'(context) {
    for (const isSlow of [true, false]) {
      const page = await open(context, { waits: true, isReal: true, prepare: (page) => page.addInitScript((isSlow) => {
        const own = window.requestAnimationFrame;
        window.requestAnimationFrame = (call) => own.call(window, (now) => {
          call(now);
          if (!window.full) return;
          const { width } = document.querySelector('canvas.screen'), takes = isSlow ? 30 * (width / window.full) ** 2 : 60;
          for (const from = performance.now(); performance.now() - from < takes;);
        });
      }, isSlow) });
      await start(page);
      await goTo(page, BETWEEN);
      const widthNow = () => page.evaluate(() => document.querySelector('canvas.screen').width), full = await widthNow();
      await page.evaluate((width) => { window.full = width; }, full);
      await round(page).click();
      await page.waitForFunction((width) => document.querySelector('canvas.screen').width < width, full, { timeout: 20_000 }).catch(() => assert.fail('a device that is late draws all pixels'));
      await page.waitForTimeout(isSlow ? 3000 : 8000); // 90 frames later one knows whether it has helped.
      if (isSlow) assert.ok(await widthNow() < 0.8 * full, `a slow device draws ${await widthNow()} px across, of ${full}`);
      else assert.equal(await widthNow(), full, 'fewer pixels do not help, and all of them do not come back');
      await page.close();
    }
  },
  async 'a jump over the scenes leaves none of their words at the end'(context) {
    const page = await inFilm(context, 0);
    await goTo(page, END);
    const left = await page.evaluate(() => [...document.querySelectorAll('.part:not([data-shown])')].filter((part) => ['--k', '--a'].some((name) => Number(getComputedStyle(part).getPropertyValue(name)) > 0)).map((part) => part.dataset.words));
    assert.deepEqual(left, [], 'the parts that are not shown, and whose words stand there (home.css)');
  },
  async 'the heading steps back while one reads the line on the machine'(context) {
    const page = await inFilm(context, 28.2), light = () => page.evaluate(() => [...document.querySelectorAll('[data-words="route"] h2 .phrase')].map((line) => Number(getComputedStyle(line).opacity)));
    assert.deepEqual(await light(), [1, 1], 'the first line, before the camera comes near');
    await goTo(page, 32);
    assert.deepEqual(await light(), [0.6, 1], 'the first line, while the line on the machine is read');
    await goTo(page, 36.8);
    assert.deepEqual(await light(), [1, 1], 'both lines, when the second one has come');
  },
  async 'a reader who is ahead of the pictures sees one of the part whose words are there'(context) {
    // No file of the way comes after the first three, and no larger picture: the last one that came is of the first part.
    const TIMES = { route: 42.8, budget: 63, tools: 86.4, key: 95.6, name: 109.3, hand: 120 }, small = async (png) => sharp(png).resize(120).blur(1).png().toBuffer();
    await context.close();
    await Promise.all(Object.entries({ pc: PC, phone: view(402, 874, 1) }).map(async ([form, own]) => {
      const both = await browser.newContext(own), page = await inFilm(both, 6), other = await open(both, { prepare: (tab) => tab.route((url) => Number(BUNDLE.exec(url.pathname)?.[4] ?? 0) > 2, () => {}) });
      const signs = other.waitForResponse(new RegExp(`/_astro/${form}\\.[^/]*\\.avif$`), { timeout: 8000 }).catch(() => null), seen = {}, right = {};
      await start(other);
      await signs;
      for (const [name, time] of Object.entries(TIMES)) {
        await goTo(page, time, 3);
        right[name] = await small(await pictureOf(page, `part-${form}-${name}`));
        await other.evaluate((top) => scrollTo({ top, behavior: 'instant' }), Math.round(scroll.inverse(time) * own.viewport.height));
        await other.waitForFunction((at) => Math.abs(window.ngxHome.film.time - at) < 0.5, time, { timeout: 5000 });
        await other.waitForTimeout(300);
        assert.equal(await partOf(other), name, `the words at ${time}`);
        seen[name] = await small(await pictureOf(other, `part-${form}-${name}-late`));
        if (name === 'tools') { // The words have gone, and those of the next part are not there yet.
          await other.evaluate((top) => scrollTo({ top, behavior: 'instant' }), Math.round(scroll.inverse(89.9) * own.viewport.height));
          await other.waitForFunction(() => Math.abs(window.ngxHome.film.time - 89.9) < 0.3, null, { timeout: 5000 });
          await other.waitForTimeout(300);
          seen.between = await small(await pictureOf(other, `part-${form}-between-late`));
        }
      }
      for (const name of Object.keys(seen)) {
        const far = await Promise.all(Object.values(right).map((png) => differs(seen[name], png))), nearest = Object.keys(right)[far.indexOf(Math.min(...far))];
        if (name === 'between') assert.ok(['tools', 'key'].includes(nearest), `${form}: after the words of tools one sees the picture of ${nearest} again`);
        else assert.equal(nearest, name, `${form}: with the words of ${name} one sees the picture of ${nearest}: ${far.map((one) => one.toFixed(1)).join(', ')} from ${Object.keys(right).join(', ')}`);
      }
      await both.close();
    }));
  },
  async 'a picture that is late does not hold the film up'(context) {
    // The files from one run on do not come. Then the last picture before it goes on as the camera does.
    const { times, runs } = JSON.parse(fs.readFileSync(path.join(site, 'src/home-page/film/reel/pc.json'), 'utf8')), WHERE = 22.9, LATE = 3; // the camera moves there, and no larger picture is near
    const run = runs.reduce((best, first, i) => (Math.abs(times[first] - WHERE) < Math.abs(times[runs[best]] - WHERE) ? i : best), 0), last = runs[run] - 1;
    /** What the page shows at a picture, some frames after the reader has come there */
    const at = async (page, i, name) => {
      const top = Math.round(scroll.inverse(times[i]) * PC.viewport.height);
      await page.evaluate(async (to) => { for (let n = 1; n <= 30; n++) { scrollTo({ top: scrollY + (to - scrollY) * n / 30, behavior: 'instant' }); await new Promise(requestAnimationFrame); } }, top);
      await page.waitForFunction((time) => Math.abs(window.ngxHome.film.time - time) < 0.05, times[i], { timeout: 4000 });
      await page.waitForTimeout(400);
      return pictureOf(page, name);
    };
    const page = await inFilm(context, 21);
    await rests(page);
    const [before, want] = [await at(page, last, 'late-before'), await at(page, last + LATE, 'late-want')];
    const other = await open(context, { prepare: (tab) => tab.route((url) => Number(BUNDLE.exec(url.pathname)?.[4] ?? 0) >= run, () => {}) }); // never answered
    await start(other);
    await goTo(other, 21, 3);
    const got = await at(other, last + LATE, 'late-got'), { shown } = await other.evaluate(() => window.ngxHome.film);
    assert.equal(shown, 'near', 'the picture is there, although its file is not');
    const [still, moved] = [await differs(before, want), await differs(got, want)];
    assert.ok(moved < 0.5 * still, `the picture that stands in for one ${LATE} later differs from it by ${moved.toFixed(1)}, and without its way by ${still.toFixed(1)}`);
    notes.push(`a picture that is late: ${moved.toFixed(1)} from the right one, and ${still.toFixed(1)} without its way`);
    await other.close();
  },
  async 'the pictures come one after the other, and not a dozen of them in one frame'(context) {
    // How many pictures are given to the graphics processor in each frame of the screen
    const page = await open(context, { waits: true, prepare: (tab) => tab.addInitScript(() => {
      const { texImage2D } = WebGL2RenderingContext.prototype;
      window.taken = [0];
      WebGL2RenderingContext.prototype.texImage2D = function (...values) {
        if (values.at(-1) instanceof VideoFrame) window.taken[window.taken.length - 1]++;
        return texImage2D.apply(this, values);
      };
      const each = () => { window.taken.push(0); requestAnimationFrame(each); };
      requestAnimationFrame(each);
    }) });
    await start(page);
    await round(page).click();
    await page.waitForTimeout(5000);
    const taken = await page.evaluate(() => window.taken), all = taken.reduce((a, b) => a + b), { times } = JSON.parse(fs.readFileSync(path.join(site, 'src/home-page/film/reel/pc.json'), 'utf8')), passed = await timeOf(page), least = times.filter((time) => time < passed).length;
    assert.ok(all >= 0.9 * least, `${all} pictures have come in five seconds, and the way has passed ${least}`);
    assert.equal(Math.max(...taken), 1, `${Math.max(...taken)} pictures come in one frame`);
  },
  async 'the play button from the start, and every way to stop it'(context) {
    const page = await open(context, { waits: true });
    await start(page);
    await page.locator('.watch').click();
    await runs(page, 'from the start', 3);
    for (const [how, stop] of Object.entries(STOPS)) {
      const before = await timeOf(page);
      await stop(page);
      await stops(page, how, before, how === 'the wheel' || how === 'a key' ? 2.5 : 1);
      // The reader goes on by hand, and then with the button from there.
      const { scroll: top } = await numbers(page);
      await page.mouse.wheel(0, 90);
      await page.waitForFunction((y) => scrollY > y + 40, top);
      await rests(page);
      const from = await timeOf(page);
      await round(page).click();
      await runs(page, `on after ${how}`);
      assert.ok(await timeOf(page) > from, `on after ${how}: the film goes back`);
    }
    await page.keyboard.press('Shift');
    await runs(page, 'with a key that does nothing');
    // The keyboard on the round button itself
    await page.keyboard.press('Escape');
    await rests(page);
    await round(page).focus();
    await page.keyboard.press('Space');
    await runs(page, 'with the space bar on the round button');
    const before = await timeOf(page);
    await page.keyboard.press('Enter');
    await stops(page, 'the Enter key on the round button', before);
    await page.locator('.rounds [data-top]').click();
    await rests(page);
    assert.deepEqual([await timeOf(page), (await numbers(page)).scroll], [0, 0], 'the other button leads back to the start');
    assert.equal(await page.evaluate(() => getComputedStyle(document.querySelector('.photo')).opacity), '1', 'the photograph is there again');
  },
  async 'the play button, and what takes the film away meanwhile'(context) {
    await context.close();
    const isGone = async (page, how, part) => {
      await page.waitForFunction(() => !('film' in document.documentElement.dataset), null, { timeout: 5000 }).catch(() => assert.fail(`${how} does not take the film away`));
      await page.waitForTimeout(400);
      await isQuiet(page, `after ${how}`, 1200);
      assert.equal(await partOf(page), part, `after ${how}, the reader is at another scene`);
    };
    for (const [how, own, end] of [
      ['less motion', PC, (page) => page.emulateMedia({ reducedMotion: 'reduce' })],
      ['a phone on its side', PHONE, (page) => page.setViewportSize({ width: PHONE.viewport.height, height: PHONE.viewport.width })],
      ['the loss of the graphics processor', PC, (page) => page.evaluate(() => document.querySelector('.screen').getContext('webgl2').getExtension('WEBGL_lose_context').loseContext())],
    ]) {
      const other = await browser.newContext(own), page = await inFilm(other, 57.2);
      await round(page).click();
      await runs(page, how, 0.6);
      await end(page);
      await isGone(page, how, 'budget');
      await other.close();
    }
    // The button of the first screen, where nothing comes
    for (const [how, prepare] of [
      ['an index that does not come', (tab) => tab.route(INDEX, (route) => route.abort())],
      ['no graphics processor', (tab) => tab.addInitScript(() => {
        const { getContext } = HTMLCanvasElement.prototype;
        HTMLCanvasElement.prototype.getContext = function (kind, ...more) { return kind === 'webgl2' ? null : getContext.call(this, kind, ...more); };
      })],
    ]) {
      const other = await browser.newContext(PC), page = await open(other, { prepare });
      await page.evaluate(() => document.querySelector('.watch').click()); // A pointer over it would bring the film before.
      await isGone(page, how, 'see');
      await other.close();
    }
  },
  async 'a finger on the screen stops the film'(context) {
    await context.close();
    const other = await browser.newContext({ ...PHONE, hasTouch: true, isMobile: true }), page = await open(other);
    await start(page);
    await page.locator('.watch').tap();
    await runs(page, 'on a phone', 3);
    const before = await timeOf(page);
    await page.touchscreen.tap(200, 300);
    await stops(page, 'a finger on the screen', before);
    await round(page).tap();
    await runs(page, 'on after a finger');
    await other.close();
  },
  async 'a run keeps the screen on, and nothing else does'(context) {
    const page = await open(context, { prepare: (tab) => tab.addInitScript(() => {
      window.lit = 0;
      let wait = 120;
      // The first lock comes later than the second one.
      Object.defineProperty(navigator, 'wakeLock', { value: { async request() { await new Promise((after) => { setTimeout(after, wait /= 2); }); window.lit++; return { async release() { window.lit--; } }; } } });
    }) }), isLit = async (wanted, when) => { await page.waitForTimeout(200); assert.equal(await page.evaluate(() => window.lit), wanted, when); };
    await start(page);
    await isLit(0, 'the page keeps the screen on for whoever does nothing');
    await round(page).click();
    await isLit(1, 'a phone goes dark while the page goes on by itself');
    await page.mouse.wheel(0, 10);
    await isLit(0, 'the screen stays on when the reader has stopped the run');
    const press = (times) => page.evaluate((times) => { for (let n = 0; n < times; n++) document.querySelector('.rounds [data-run]').click(); }, times);
    await press(2);
    await isLit(0, 'the screen stays on after a run that ended at once');
    await press(3);
    await isLit(1, 'a phone goes dark in a run that begins right after another one');
  },
  async 'the end of the film, and again from the start'(context) {
    const page = await inFilm(context, 113);
    await round(page).click();
    await page.waitForFunction(() => document.querySelector('.rounds').dataset.state === 'end', null, { timeout: 1000 * (SECONDS - play.inverse(113) + 3) });
    await rests(page);
    assert.deepEqual(await stateOf(page), { state: 'end', label: words.replay });
    const { time, scroll: top } = await numbers(page);
    assert.deepEqual([time, Math.round(top)], [END, Math.round(WINDOWS * PC.viewport.height)], 'the film and the page are at the end');
    await isQuiet(page, 'at the end');
    const ring = () => page.evaluate(() => parseFloat(getComputedStyle(document.querySelector('.ring circle')).strokeDashoffset));
    assert.ok(Math.abs(await ring()) < 0.001, `the ring is not closed (${await ring()})`);
    await round(page).click();
    await page.waitForFunction(() => Number(document.documentElement.dataset.time) < 5, null, { timeout: 2000 }).catch(() => assert.fail('the film does not start again from the start'));
    await runs(page, 'again', 2);
    await page.keyboard.press('Escape');
    for (const at of [28.2, 63, 95.6]) {
      await goTo(page, at);
      const want = 1 - play.inverse(await timeOf(page)) / SECONDS;
      assert.ok(Math.abs(await ring() - want) < 0.004, `the ring is ${await ring()} open at ${at}, not ${want.toFixed(3)}`);
    }
  },
  async 'the whole film takes the seconds of its timetable'(context) {
    const page = await context.newPage(), { height } = PC.viewport;
    await page.clock.install();
    await noteNew(page);
    await page.goto(home);
    await page.clock.runFor(4000); // The film comes on its own.
    await page.waitForFunction(() => 'time' in document.documentElement.dataset && !('loading' in document.documentElement.dataset), null, { polling: 100, timeout: 30_000 });
    const got = () => page.evaluate(() => ({ made: window.made, kinds: [...window.kinds].sort() })), first = await got();
    await page.locator('.watch').click();
    await page.clock.runFor((SECONDS - 1) * 1000);
    assert.equal((await stateOf(page)).state, 'play', `the film ends before ${SECONDS - 1} seconds`);
    await page.clock.runFor(1500);
    assert.deepEqual([(await stateOf(page)).state, await page.evaluate(() => Math.round(scrollY))], ['end', Math.round(WINDOWS * height)], `the film is not at its end after ${SECONDS} seconds`);
    assert.deepEqual(await got(), first, 'the graphics processor has got something for the first time on the way');
  },
  async 'the header offers all topics, wherever the reader is'(context) {
    const page = await open(context), pill = page.locator('.home-header .pill');
    await start(page);
    for (const time of [0, 35, 72, END]) {
      await goTo(page, time);
      await pill.click();
      await isOpen(page, 'others', `the header at ${time}`);
      await page.keyboard.press('Escape');
      await isOpen(page, null, `the header at ${time}, closed`);
    }
  },
  async 'a card while the page goes on by itself'(context) {
    const page = await inFilm(context, 28.2), waits = async (what, name) => {
      await isOpen(page, name, what);
      await rests(page);
      await isQuiet(page, `behind the card of ${what}`);
      const before = await timeOf(page);
      await page.keyboard.press('Escape');
      await isOpen(page, null, `${what}, closed`);
      await runs(page, `on after the card of ${what}`);
      assert.ok(await timeOf(page) >= before, `after the card of ${what}, the film goes back`);
    };
    await round(page).click();
    await runs(page, 'before a card');
    await page.locator('.home-header .pill').click();
    await waits('the header', 'others');
    // The button below the answer comes when it has happened, and stays long enough to be pressed.
    const button = page.locator('.scene-route[data-offers] .try');
    assert.equal(await button.count(), 0, 'the button of a scene is there before the answer');
    await button.waitFor({ timeout: 15_000 });
    assert.ok(await timeOf(page) >= ANSWERS.route[1], 'the button of a scene is there before the answer');
    await button.click();
    await waits('a scene', 'route');
    // Whoever has stopped the page by hand before the card is not taken along.
    await page.keyboard.press('ArrowDown');
    await rests(page);
    await page.locator('.home-header .pill').click();
    await isOpen(page, 'others', 'a card at rest');
    await page.keyboard.press('Escape');
    await isOpen(page, null, 'a card at rest, closed');
    await rests(page);
    assert.equal((await stateOf(page)).state, 'idle', 'a card starts the film');
  },
  async 'the topics stand in the middle of the ruby, or below it in a narrow window'(context) {
    await context.close();
    for (const [name, own] of Object.entries(READ)) {
      const other = await browser.newContext(own), page = await inFilm(other, END);
      if (own.viewport.width < 600) { // The ring is as wide as the window there, and goes up behind the header (frameOf() in film/plan.js).
        const [middle, top, header] = await page.evaluate(() => [parseFloat(document.querySelector('.stage').style.getPropertyValue('--ruby-top')), document.querySelector('.handover').getBoundingClientRect().top, document.querySelector('.home-header').getBoundingClientRect().bottom]), edge = middle + own.viewport.width / 2;
        assert.ok(edge <= top + 1 && edge - header >= 0.4 * own.viewport.width, `${name}: the ring around the ruby ends at ${edge.toFixed(0)} px, between the header, which ends at ${header.toFixed(0)}, and the topics, which start at ${top.toFixed(0)}`);
        await other.close();
        continue;
      }
      const words = await page.locator('.handover').evaluate((element) => { const { left, right, top, bottom } = element.getBoundingClientRect(); return [(left + right) / 2, (top + bottom) / 2]; });
      const ring = await ringOf(await pictureOf(page, `ruby-${name}`), words);
      assert.ok(ring?.points > 60, `${name}: the ring around the last ruby is not found`);
      const [across, down] = [words[0] - ring.x, words[1] - ring.y];
      assert.ok(Math.hypot(across, down) <= 0.03 * ring.radius, `${name}: the words are ${across.toFixed(0)} and ${down.toFixed(0)} px beside the middle of the ring around the ruby, across and down, whose inner edge has a radius of ${ring.radius.toFixed(0)}`);
      await other.close();
    }
  },
  async 'the ruby answers, and is as before'(context) {
    await context.close();
    for (const [name, own] of Object.entries({ PC, PHONE })) {
      const other = await browser.newContext(own), page = await inFilm(other, END);
      await page.evaluate(() => { navigator.clipboard.writeText = () => Promise.resolve(); });
      const before = await pictureOf(page, `answer-${name}-before`), give = page.locator('.topics [data-open="docker"]');
      const lightOf = async (png) => (await sharp(png).stats()).channels.slice(0, 3).reduce((sum, { mean }) => sum + mean, 0);
      const { scroll: top } = await numbers(page);
      await give.click();
      await isOpen(page, 'docker', `${name}: a topic at the end`);
      await page.locator('#card-docker [data-copy]').click();
      await isQuiet(page, 'behind a card whose text has been copied');
      await page.locator('#card-docker .shut-card').click();
      await page.waitForFunction((time) => Number(document.documentElement.dataset.time) > time, END + 0.7, { timeout: 3000 }).catch(() => assert.fail(`${name}: the ruby does not answer`));
      assert.equal(await page.evaluate(() => getComputedStyle(document.querySelector('.says')).pointerEvents !== 'x' && 'answers' in document.documentElement.dataset), true, `${name}: what is said does not go into the ruby`);
      const during = await pictureOf(page, `answer-${name}`);
      assert.ok(await lightOf(during) > await lightOf(before) + 3, `${name}: the ruby does not light (${(await lightOf(before)).toFixed(1)}, then ${(await lightOf(during)).toFixed(1)})`);
      await page.waitForFunction((time) => document.documentElement.dataset.time === time, END.toFixed(2), { timeout: (ANSWER - END) * 1000 + 3000 });
      await rests(page);
      await page.waitForTimeout(500);
      assert.deepEqual(await page.evaluate(() => ['answers' in document.documentElement.dataset, getComputedStyle(document.querySelector('.says')).opacity, scrollY]), [false, '1', top], `${name}: the words are not back in their place`);
      const far = await differs(before, await pictureOf(page, `answer-${name}-after`));
      assert.ok(far <= SAME, `${name}: the ruby is not as before (${far.toFixed(2)} of 255, over ${SAME})`);
      await other.close();
    }
  },
  async 'a reader with the keyboard keeps sight of the topic to which the focus comes back'(context) {
    const page = await inFilm(context, END), topic = page.locator('.topics [data-open="route"]');
    await page.evaluate(() => { navigator.clipboard.writeText = () => Promise.resolve(); });
    await page.locator('.topics [data-open="use"]').focus();
    await page.keyboard.press('Tab');
    await page.keyboard.press('Enter');
    await isOpen(page, 'route', 'a topic with the keyboard');
    await page.locator('#card-route [data-copy]').focus();
    await page.keyboard.press('Enter');
    await page.keyboard.press('Escape');
    await page.waitForFunction(() => 'answers' in document.documentElement.dataset, null, { timeout: 3000 }).catch(() => assert.fail('the ruby does not answer'));
    await page.waitForTimeout(400);
    assert.deepEqual(await topic.evaluate((element) => [element === document.activeElement, getComputedStyle(element.closest('.topics')).opacity]), [true, '1'], 'the topic with the focus, while the ruby answers');
  },
  async 'another paint, and back'(context) {
    const page = await inFilm(context, 28.2), choose = async (scheme) => { await goTo(page, 0); await page.locator(`.schemes input[value="${scheme}"]`).check({ force: true }); await goTo(page, 28.2, 2); await page.waitForTimeout(500); await rests(page); };
    const own = await pictureOf(page, 'paint-midnight');
    for (const scheme of ['gunmetal', 'candy']) {
      await choose(scheme);
      const far = await differs(own, await pictureOf(page, `paint-${scheme}`));
      assert.ok(far > 1.5, `${scheme} is not another paint in the film (${far.toFixed(2)} of 255)`);
    }
    await choose('midnight');
    const far = await differs(own, await pictureOf(page, 'now'));
    assert.ok(far <= SAME, `the first paint is another one after the others (${far.toFixed(2)} of 255, over ${SAME})`);
  },
  async 'a paint that does not come'(context) {
    const page = await inFilm(context, 28.2, { prepare: (tab) => tab.route(/\/_astro\/(gunmetal|candy)\.[^/]*\.bin$/, (route) => (route.request().url().includes('candy') ? route.abort() : route.fulfill({ status: 404, body: 'x'.repeat(40_000) }))) });
    const own = await pictureOf(page, 'paint-own');
    for (const scheme of ['gunmetal', 'candy']) {
      await page.evaluate((value) => document.querySelector(`.schemes input[value="${value}"]`).click(), scheme);
      await page.waitForTimeout(500);
      const far = await differs(own, await pictureOf(page, 'now'));
      assert.ok(far <= SAME, `without the paint ${scheme}, the film is another picture (${far.toFixed(2)} of 255, over ${SAME})`);
    }
    assert.deepEqual(errorsOf(page), []);
  },
  async 'a device that plays only the second codec well'(context) {
    const page = await open(context, { prepare: (tab) => tab.addInitScript(() => { navigator.mediaCapabilities.decodingInfo = async ({ video }) => ({ supported: true, smooth: true, powerEfficient: video.contentType.includes('av01') }); VideoDecoder.isConfigSupported = async (config) => ({ supported: true, config }); }) });
    await page.evaluate(() => { dispatchEvent(new Event('wheel')); });
    for (let i = 0; i < 100 && !page.asked.some((url) => BUNDLE.test(url)); i++) await page.waitForTimeout(100);
    assert.deepEqual([...new Set(page.asked.flatMap((url) => BUNDLE.exec(url)?.[2] ?? []))], ['av1'], 'the codec that saves the battery');
  },
  async 'a browser without the first codec'(context) {
    if (!playsH265) return notes.push('this browser does not have the first codec');
    const page = await open(context);
    await start(page);
    await goTo(page, BETWEEN);
    const own = await pictureOf(page, 'codec-1'), other = await inFilm(context, BETWEEN, { prepare: (tab) => tab.addInitScript(() => {
      const { isConfigSupported } = VideoDecoder;
      VideoDecoder.isConfigSupported = async (config) => (config.codec.startsWith('hvc1') ? { supported: false, config } : isConfigSupported.call(VideoDecoder, config));
    }) });
    assert.deepEqual([...new Set(other.asked.flatMap((url) => BUNDLE.exec(url)?.[2] ?? []))], ['av1'], 'the bundles of the second codec are loaded');
    assert.equal(await other.evaluate(() => window.ngxHome.film.shown), 'full', `the film itself is seen at ${BETWEEN}`);
    const far = await differs(own, await pictureOf(other, 'codec-2'));
    assert.ok(far <= 3, `the second codec shows another picture (${far.toFixed(2)} of 255)`);
    notes.push(`the second codec ${far.toFixed(2)}`);
  },
  async 'a phone that does not play the codec of phones'(context) {
    await context.close();
    const other = await browser.newContext(PHONE), page = await open(other, { prepare: (tab) => tab.addInitScript(() => {
      const { isConfigSupported } = VideoDecoder;
      VideoDecoder.isConfigSupported = async (config) => (config.codec.startsWith('hvc1') ? { supported: false, config } : isConfigSupported.call(VideoDecoder, config));
    }) });
    page.playsH265 = false;
    await start(page);
    await goTo(page, BETWEEN);
    assert.deepEqual([...new Set(page.asked.flatMap((url) => BUNDLE.exec(url)?.slice(1, 4).join(' ') ?? []))], ['phone av1 small'], 'the bundles for a phone without H.265');
    await other.close();
  },
  async 'another window on the way, and one that is too low'(context) {
    const page = await inFilm(context, 57.2), textures = () => page.evaluate(() => window.textures), before = await textures();
    for (const [width, height, form] of [[402, 874, 'phone'], [768, 1024, 'phone'], [1200, 800, 'pc'], [1440, 900, 'pc']]) {
      await turnTo(page, { width, height });
      await rests(page);
      assert.equal(await partOf(page), 'budget', `the reader does not stay at the scene at ${width}x${height}`);
      assert.ok(Math.abs(await timeOf(page) - 57.2) < 1, `the film goes to ${await timeOf(page)} at ${width}x${height}`);
      assert.ok(page.asked.some((url) => BUNDLE.exec(url)?.[1] === form), `the film for ${width}x${height} is loaded`);
    }
    // Two runs of pictures and a part of a third one, at most, and never those of the other form. A picture has two textures.
    assert.ok(await textures() <= before + 48, `the film keeps ${await textures()} pictures on the graphics processor after four windows, and ${before} before`);
    await turnTo(page, { width: 844, height: 390 });
    assert.ok(!await isFilm(page));
    await rests(page);
    assert.equal(await partOf(page), 'budget', 'the reader does not stay at the scene on a page of parts');
    await turnTo(page, { width: 390, height: 844 });
    assert.ok(await isFilm(page));
    await rests(page);
    assert.equal(await partOf(page), 'budget', 'the reader does not stay at the scene when the film is back');
    assert.deepEqual(errorsOf(page), []);
  },
  async 'the bars of the browser on a tablet come and go while the reader scrolls'(context) {
    await context.close();
    for (const own of [view(1376, 1010), view(1032, 1320)]) {
      const other = await browser.newContext(own), page = await inFilm(other, 30);
      // Safari changes the height of the window by some 60 px and says so, and the units svh and lvh stay the same.
      const moved = await page.evaluate(async () => {
        const all = innerHeight, from = scrollY, wait = (time) => new Promise((resolve) => { setTimeout(resolve, time); }), tell = (height) => {
          Object.defineProperty(window, 'innerHeight', { configurable: true, get: () => height });
          dispatchEvent(new Event('resize'));
        };
        const places = [];
        for (const height of [all - 64, all, all - 64, all]) {
          scrollTo({ top: scrollY + 220, behavior: 'instant' });
          await wait(30);
          tell(height);
          await wait(30);
          places.push(scrollY - from);
        }
        return places;
      });
      assert.deepEqual(moved, [220, 440, 660, 880], `at ${own.viewport.width}x${own.viewport.height}, the page goes back under the finger of the reader`);
      // A bar that stays, such as that of the tabs, makes the window smaller. The reader stays at the moment.
      await rests(page);
      const before = await timeOf(page), top = await page.evaluate(() => scrollY);
      await page.evaluate(() => {
        const { pixels } = window.ngxHome;
        window.ngxHome.pixels = (length) => pixels(length) - (length === '100svh' ? 36 : 0);
        dispatchEvent(new Event('resize'));
      });
      await rests(page);
      assert.ok(Math.abs(await timeOf(page) - before) < 0.05 && await page.evaluate(() => scrollY) < top, `with another bar, the film goes from ${before} to ${await timeOf(page)}`);
      assert.deepEqual(errorsOf(page), []);
      await other.close();
    }
  },
  async 'a phone that was on its side'(context) {
    await context.close();
    const other = await browser.newContext(view(844, 390)), page = await open(other);
    assert.ok(!await isFilm(page));
    await page.evaluate(() => new Promise((resolve) => {
      addEventListener('scroll', () => requestAnimationFrame(resolve), { once: true });
      document.querySelector('.scene-tools').scrollIntoView({ block: 'center', behavior: 'instant' });
    }));
    await turnTo(page, { width: 390, height: 844 });
    await page.waitForFunction(() => window.draws > 0, null, { timeout: 15_000 });
    await rests(page);
    assert.equal(await partOf(page), 'tools', 'the reader does not stay at the scene');
    await other.close();
  },
  async 'a step back from another page, and the page loaded again'(context) {
    const page = await inFilm(context, 57.2);
    await page.locator('.home-header .docs-link').click();
    await page.waitForURL(/\/docs\/$/);
    await page.goBack();
    await page.waitForFunction(() => window.draws > 0, null, { timeout: 15_000 });
    await rests(page);
    assert.equal(await partOf(page), 'budget', 'after a step back, the reader is at another scene');
    // The browser goes back to the scroll position before the film is there.
    await page.route(/\/_astro\/film\.[^/]*\.js$/, async (route) => { await new Promise((resolve) => { setTimeout(resolve, 800); }); await route.continue(); });
    await page.reload();
    await page.waitForFunction(() => window.draws > 0, null, { timeout: 15_000 });
    await rests(page);
    assert.equal(await partOf(page), 'budget', 'when the page is loaded again, the reader is at another scene');
    await turnTo(page, { width: 1180, height: 600 }); // The same scroll position is another scene there.
    await rests(page);
    assert.equal(await partOf(page), 'budget', 'in another window after that, the reader is at another scene');
  },
  async 'a link to the asks, and the one that skips the header'(context) {
    const page = await open(context, { url: `${home}#agent` });
    await page.waitForFunction((end) => Number(document.documentElement.dataset.time) === end, END, { timeout: 15_000 }).catch(() => assert.fail('a link to the asks does not lead to the end of the film'));
    await rests(page);
    assert.equal(await partOf(page), 'hand');
    await page.waitForFunction(() => document.activeElement?.id === 'agent', null, { timeout: 3000 }).catch(() => assert.fail('a link to the asks does not give them the focus'));
    const other = await open(context, { waits: true });
    await start(other);
    for (const key of ['Tab', 'Enter']) await other.keyboard.press(key);
    await rests(other);
    assert.deepEqual([await timeOf(other), (await numbers(other)).scroll], [0, 0], 'the link that skips the header moves the film');
    await other.keyboard.press('Tab');
    assert.ok(await other.evaluate(() => document.activeElement.matches('.watch')), 'the play button does not follow the link that skips the header');
  },
  async 'to the end of the page and back with the keyboard'(context) {
    const page = await open(context);
    await start(page);
    await page.keyboard.press('End');
    await page.waitForFunction(() => Math.abs(document.documentElement.scrollHeight - innerHeight - scrollY) <= 2);
    await rests(page);
    assert.equal(await timeOf(page), END, 'the film is at its end above the footer');
    assert.ok(await page.evaluate(() => document.querySelector('.home-header').getBoundingClientRect().bottom <= document.querySelector('.home-footer').getBoundingClientRect().top), 'the header does not lie over the footer');
    await isQuiet(page, 'at the end of the page');
    await page.keyboard.press('Home');
    await page.waitForFunction(() => scrollY === 0);
    await rests(page);
    assert.equal(await timeOf(page), 0);
  },
  async 'a card on the way'(context) {
    const page = await inFilm(context, 57.2), before = await numbers(page);
    await page.locator('.home-header .pill').click();
    await isOpen(page, 'others', 'the header');
    await isQuiet(page, 'behind a card');
    await page.keyboard.press('Escape');
    await isOpen(page, null, 'the header, closed');
    await rests(page);
    const after = await numbers(page);
    assert.deepEqual([after.time, after.scroll], [before.time, before.scroll], 'the reader is at the same moment again');
  },
  async 'less motion from the middle on'(context) {
    const page = await inFilm(context, 57.2);
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await showsParts(page, 'the reader wants less motion', 'budget');
  },
  async 'the index of the film does not come'(context) {
    const page = await open(context, { prepare: (tab) => tab.route(INDEX, (route) => route.abort()) });
    await page.evaluate(() => { dispatchEvent(new Event('wheel')); });
    await showsParts(page, 'The page shows its pictures');
  },
  async 'the server does not have the bundles any more'(context) {
    const page = await inFilm(context, 28.2, { prepare: (tab) => tab.route(BUNDLE, (route) => (tab.isGone ? route.fulfill({ status: 404, body: '' }) : route.continue())) });
    page.isGone = true;
    await page.evaluate((top) => scrollTo({ top, behavior: 'instant' }), Math.round(scroll.inverse(88) * PC.viewport.height));
    await showsParts(page, '404 for a part of the film', 'tools');
  },
  async 'the connection is lost, and comes back'(context) {
    const page = await inFilm(context, 28.2, { prepare: (tab) => tab.route(BUNDLE, (route) => (tab.isCut ? route.abort() : route.continue())) });
    page.isCut = true;
    await page.evaluate((top) => scrollTo({ top, behavior: 'instant' }), Math.round(scroll.inverse(86.4) * PC.viewport.height));
    await page.waitForTimeout(7000);
    // The words and the asks go on without the line, and the page does not become another one.
    assert.deepEqual([await isFilm(page), await partOf(page)], [true, 'tools'], 'without a connection, the reader sees the words of the scene');
    await page.locator('.home-header .pill').click();
    await isOpen(page, 'others', 'the header without a connection');
    await page.keyboard.press('Escape');
    page.isCut = false;
    await page.waitForFunction(() => ['full', 'fine'].includes(window.ngxHome.film.shown), null, { timeout: 15_000 }).catch(() => assert.fail('the film does not go on when the connection is back'));
  },
  async 'a bundle comes only when it is asked for again'(context) {
    const failed = new Set(), page = await inFilm(context, 57.2, { prepare: (tab) => tab.route(BUNDLE, (route) => {
      const url = route.request().url();
      return failed.has(url) ? route.continue() : (failed.add(url), route.abort());
    }) });
    await page.waitForTimeout(1800);
    await rests(page);
    assert.ok(await isFilm(page), 'one failure ends the film');
    const fresh = await inFilm(context, 57.2), far = await differs(await pictureOf(page, 'now'), await pictureOf(fresh, 'again'));
    assert.ok(far <= SAME, `the picture is not there after the second try (${far.toFixed(2)} of 255)`);
  },
  async 'a bundle cannot be taken apart'(context) {
    const page = await inFilm(context, 28.2, { prepare: (tab) => tab.route(BUNDLE, async (route) => {
      if (!tab.isBroken) return route.continue();
      const answer = await route.fetch(), body = await answer.body();
      for (let i = 0; i < body.length; i++) body[i] = (i * 151 + 43) % 256;
      return route.fulfill({ response: answer, body });
    }) });
    page.isBroken = true;
    await page.evaluate((top) => scrollTo({ top, behavior: 'instant' }), Math.round(scroll.inverse(88) * PC.viewport.height));
    await showsParts(page, 'The page shows its pictures', 'tools');
  },
  async 'the browser takes the decoder back'(context) {
    // A browser may close a decoder that has had nothing to do for a while (WebCodecs, "Resource Reclamation").
    const page = await inFilm(context, 28.2, { prepare: (tab) => tab.addInitScript(() => {
      const Own = VideoDecoder;
      window.VideoDecoder = class extends Own {
        constructor(init) { super(init); window.takeBack = () => { if (this.state !== 'closed') this.close(); init.error(new DOMException('Codec reclaimed due to inactivity.', 'QuotaExceededError')); }; }
      };
    }) });
    await page.evaluate(() => window.takeBack());
    await page.waitForTimeout(300);
    assert.ok(await isFilm(page), 'the film ends when the browser takes its decoder back');
    await goTo(page, 57.2, 3);
    const fresh = await inFilm(context, 57.2), far = await differs(await pictureOf(page, 'now'), await pictureOf(fresh, 'again'));
    assert.ok(far <= SAME, `the film does not go on with another decoder (${far.toFixed(2)} of 255)`);
  },
  async 'the browser can take none of the films apart'(context) {
    const page = await open(context, { prepare: (tab) => tab.addInitScript(() => { VideoDecoder.isConfigSupported = async (config) => ({ supported: false, config }); }) });
    await page.evaluate(() => { dispatchEvent(new Event('wheel')); });
    await showsParts(page, 'the browser cannot take the film apart');
    assert.deepEqual(page.asked.filter((url) => BUNDLE.test(url)), [], 'no bundle is loaded that nothing can take apart');
  },
  async 'one mishap of the decoder'(context) {
    const page = await inFilm(context, 28.2, { prepare: (tab) => tab.addInitScript(() => {
      const Own = VideoDecoder;
      window.VideoDecoder = class extends Own {
        constructor(init) { super(init); window.trip = () => { if (this.state !== 'closed') this.close(); init.error(new DOMException('Decoding error.', 'EncodingError')); }; }
      };
    }) });
    await page.evaluate(() => window.trip());
    await goTo(page, 57.2, 3);
    assert.ok(await isFilm(page), 'one mishap ends the film');
  },
  async 'the browser takes the canvas away'(context) {
    const page = await inFilm(context, 57.2);
    await page.evaluate(() => document.querySelector('.screen').getContext('webgl2').getExtension('WEBGL_lose_context').loseContext());
    await showsParts(page, 'the graphics processor has gone', 'budget');
  },
};

try {
  // Its name stays out of what this check says: the lines are quoted in pull requests.
  const page = await browser.newPage();
  const renderer = await page.evaluate(() => {
    const gl = document.createElement('canvas').getContext('webgl2', { failIfMajorPerformanceCaveat: true });
    return gl && gl.getParameter(gl.getExtension('WEBGL_debug_renderer_info')?.UNMASKED_RENDERER_WEBGL ?? gl.RENDERER);
  });
  await page.goto(home); // WebCodecs is there for pages from a server only.
  playsH265 = await page.evaluate(() => VideoDecoder.isConfigSupported({ codec: 'hvc1.1.6.L120.90', codedWidth: 720, codedHeight: 1440 }).then(({ supported }) => supported, () => false));
  await page.close();
  if (!renderer || /swiftshader|llvmpipe|software/i.test(renderer)) {
    console.log(`check-home-film: SKIPPED, nothing was looked at: ${renderer ? 'no graphics processor' : 'no WebGL 2'}`);
    process.exitCode = SKIPPED;
  } else {
    const failures = [], ALONE = /play button|a finger|quick finger|a card while|end of the film|a jump|one after the other|many pixels/; // They measure time.
    const inContext = (own, run) => async () => {
      const context = await browser.newContext(own);
      try {
        await run(context);
      } finally {
        await context.close();
      }
    };
    const looks = [
      ...Object.entries(JOINS).map(([name, own]) => [`join ${name}`, () => checkJoin(name, own)]),
      ...Object.entries({ PC, PHONE }).map(([name, own]) => [`way ${name}`, () => checkWay(name, own)]),
      ...Object.entries(READ).map(([name, own]) => [`words ${name}`, () => checkWords(name, own)]),
      ...Object.entries(CASES).map(([name, run]) => [name, inContext(PC, run)]),
    ].filter(([name]) => name.includes(options.only)), cases = looks.length;
    if (!cases) failures.push(`no look has "${options.only}" in its name`);
    const work = async (some) => { for (let next = some.shift(); next; next = some.shift()) await next[1]().catch((error) => { failures.push(`${next[0]}: ${error.message}`); }); };
    const [alone, others] = [true, false].map((isAlone) => looks.filter(([name]) => ALONE.test(name) === isAlone));
    await Promise.all(Array.from({ length: TOGETHER }, () => work(others)));
    await work(alone);
    for (const failure of failures) console.log(failure);
    if (failures.length) {
      console.log(`check-home-film: ${failures.length} of ${cases} failed; pictures are in build-screenshots/home-film/`);
      process.exitCode = 1;
    } else console.log(`check-home-film: ok on a graphics processor; ${cases} looks at the way down and up, the words, the play button, what a reader does and what can fail${options.only ? ` (only "${options.only}")` : ''}${notes.map((note) => `; ${note}`).join('')}`);
  }
} finally {
  await browser.close();
  await server.close();
}

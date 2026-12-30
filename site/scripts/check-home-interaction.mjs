// The home pages in the browsers (site/DESIGN.md, "The home page"): the
// place of the words and of the pictures, the lights after the load, what one
// can press, and the page whose parts stand below each other. Then the guide
// with the examples, and the not-found page. The film itself needs a graphics
// processor: check-home-film.mjs. Its first screen is checked here.
//
// The asks ("The asks of the home page"): every button that hands over an ask
// opens its card, and the list of the other asks opens theirs. The card copies
// its text to the letter, says so, and moves nothing; it hands over what a
// reader has changed in it. It is a step of the browser's history, and whatever
// closes it brings the reader back to the same place and the focus to what was
// pressed. All of it works with the keyboard alone, with a refused clipboard, in
// a browser without popovers, and without scripts a list opens the cards.
//
// The motion is checked against "The pictures of the home page": the lights
// after the load are painted layers and the words of the first screen, run
// once and end within five seconds in the finished photograph. One light goes
// on: the one that runs down to the lower edge of the window. Reduced motion,
// a low window, print, a page without JavaScript and a browser without WebGL 2
// or without a decoder show the finished pictures and load nothing of the film.
//
//   node scripts/check-home-interaction.mjs [--engine chromium|webkit] [--only WORD]
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { chromium, webkit } from 'playwright';
import sharp from 'sharp';
import { serve } from './lib/serve.mjs';
import { PHONE, patternsFor } from './lib/patterns.mjs';
import { allowFilm, areWhole, GRAPHICS, isFilm, turnTo } from './lib/home-film.mjs';
import { PHOTOGRAPHS } from './lib/home-photograph.mjs';
import { contrasts, linesOf } from './lib/text-contrast.mjs';
import { themeColors } from './lib/tokens.mjs';
import { claudeLink, codexLink } from './lib/page-actions.mjs';
import { examples } from './lib/proxy-examples.mjs';
import { SITE_URL } from './lib/site.mjs';
import { ASKS, LIST, SCENE_ASKS, TOPICS, askText } from '../src/home-page/asks.mjs';
import { ANSWERS, END, OFFERS, WINDOWS, WORDS, scroll } from '../src/home-page/film/plan.js';
import { SCHEMES } from '../src/home-page/film/schemes.mjs';
import { PANELS } from '../src/home-page/panels.mjs';
import { HOME } from '../src/home-page/text.mjs';

const site = path.resolve(new URL('..', import.meta.url).pathname);
const options = { engine: '', only: '' };
for (let i = 2; i < process.argv.length; i += 2) {
  const name = process.argv[i].slice(2), value = process.argv[i + 1];
  assert.ok(value && name in options && (name !== 'engine' || ['chromium', 'webkit'].includes(value)), 'usage: check-home-interaction.mjs [--engine chromium|webkit] [--only WORD]');
  options[name] = value;
}
const engines = [chromium, webkit].filter((engine) => !options.engine || engine.name() === options.engine);
const server = await serve(path.join(site, 'dist')), media = await serve(path.join(site, 'dist'), { 'access-control-allow-origin': '*' }); // as the host of the pictures of the film
const routes = ['/', '/ja/'];
// site/DESIGN.md, "The home page": the longest page whose parts stand below each other
const HEIGHT = { pc: 7000, phone: 5500 };
// What the film loads: its program, its index and its pictures
const FILM = /\/_astro\/(film|files-(pc|phone)|(pc|phone)(-[\w-]+)?)\.[\w-]+\.(js|json|bin|avif)$/, PROGRAM = /\/_astro\/(film|files-(pc|phone)|pc|phone)\.[\w-]+\.(js|json)$/;
const MOTION_END = 2500;
const PAGE_COLOR = `rgb(${/(..)(..)(..)$/.exec(themeColors('home')['--color-bg-primary']).slice(1).map((x) => parseInt(x, 16)).join(', ')})`;
// The words are measured in these windows as well: a small phone, a phone
// without the bars of its browser and one on its side, a tablet in both ways, a
// small window of a computer, half of a large screen and all of it.
const SHAPES = [[320, 640], [402, 874], [844, 390], [768, 1024], [1024, 768], [1024, 1366], [1032, 1253], [800, 640], [960, 950], [1920, 1080]];

// Text of twice the size, in the layouts for a wide window and for a phone
const LARGE_TEXT = [[1440, 900], [402, 874], [390, 664], [1024, 1366]];

const SCENES = Object.keys(HOME.en.scenes), IDS = Object.keys(ASKS.en), FIRST = TOPICS[0];
const langOf = (route) => (route === '/ja/' ? 'ja' : 'en');

// The pages of a browser share its clipboard: only one of them copies at a time.
let turn = Promise.resolve();
const alone = (work) => { const own = turn.then(work); turn = own.catch(() => {}); return own; };

const codeText = (pre) => pre.locator('.ec-line').allTextContents().then((lines) => lines.map((line) => line.replace(/\n$/, '')).join('\n'));

async function checkBlock(pre, expected) {
  assert.ok(await pre.isVisible(), 'the code block is visible');
  assert.ok(await pre.evaluate((el) => el.scrollWidth <= el.clientWidth + 1), 'the code block fits without horizontal scrolling');
  assert.equal(await codeText(pre), expected, 'the code block displays the original source');
}

async function checkCopies(page, scope, expected, copy) {
  if (!copy) return;
  const buttons = scope.locator('.copy button');
  assert.equal(await buttons.count(), expected.length);
  for (const [i, code] of expected.entries()) {
    const button = buttons.nth(i);
    assert.equal((await button.getAttribute('data-code')).replaceAll('\x7f', '\n'), code, 'the copy payload matches the source');
    await alone(async () => {
      await button.click();
      await page.waitForFunction(async (source) => (await navigator.clipboard.readText()) === source, code);
    });
  }
}

// ---- Places ----
const measure = (page) => page.evaluate((rubies) => {
  const box = (el) => { const { left, right, top, bottom, width, height } = el.getBoundingClientRect(); return { left, right, top: top + scrollY, bottom: bottom + scrollY, width, height }; };
  const shown = (q) => [...document.querySelectorAll(q)].filter((el) => el.checkVisibility() && el.getClientRects().length);
  const one = (q) => box(shown(q)[0]);
  // A line of large words is as wide as its letters. The space that the face leaves before the first one is taken back
  // (home.css), so that the letter itself starts at the edge.
  const line = (el) => {
    const range = document.createRange();
    range.selectNodeContents(el);
    const { left, right } = box(range);
    return { ...box(el), left: left - parseFloat(getComputedStyle(el).marginLeft), right };
  };
  /** Where the words of the header and of the footer start and end */
  const edges = (q) => { const el = document.querySelector(q), { left, right, top, bottom } = box(el), s = getComputedStyle(el); return { left: left + parseFloat(s.paddingLeft), right: right - parseFloat(s.paddingRight), top, bottom }; };
  const { dataset } = document.documentElement, photo = one('.photo');
  const { place: [x, y], radius } = rubies['low' in dataset ? 'low' : photo.width > photo.height ? 'wide' : 'tall'];
  return {
    viewport: { width: innerWidth, height: innerHeight, client: document.documentElement.clientWidth },
    isFilm: 'film' in dataset, hasScripts: 'homeScript' in dataset, scroll: document.documentElement.scrollWidth, height: document.documentElement.scrollHeight,
    header: edges('.home-header'), footer: edges('.home-footer'), topics: shown('.handover').map(box)[0]?.top, items: shown('.home-header > *').map(box),
    title: shown('.home h1 .phrase').map(line), buttons: shown('.watch').map(box), hints: shown('.scroll').map(line), samples: shown('.schemes label').map(box),
    ruby: { x: photo.left + x * photo.width, y: photo.top + y * photo.height, radius: radius * photo.width },
    left: [...shown(':is(.home h1, .scene h2) .phrase').map((el) => [el.textContent, line(el).left]), ...shown('.home-header .site-title, .watch').map((el) => [el.className, box(el).left])],
    parts: shown('.part').map((part) => ({
      name: part.dataset.words, ...box(part),
      pictures: (part.matches('.see') ? shown('.photo .lit img') : shown(`.${part.className.split(' ').at(-1)} .panel img`)).map((image) => ({ ...box(image.closest('.panel, .photo')), isThere: image.complete && image.naturalWidth > 0 })),
    })),
    controls: shown(':is(.home, .home-header, .home-footer) :is(a, button, label, input:not(label input))').filter((el) => el.matches('a, button, label') || getComputedStyle(el).visibility !== 'hidden').map((el) => [el.textContent.trim() || el.getAttribute('aria-label') || el.className, Math.min(box(el).width, box(el).height)]),
  };
}, Object.fromEntries(Object.entries(PHOTOGRAPHS).map(([name, { ruby }]) => [name, ruby])));

/** The page does not go to the side, however a reader tries. */
async function checkSideways(page, what) {
  const got = await page.evaluate(() => {
    const { scrollLeft, scrollWidth, clientWidth } = document.documentElement, { scrollY } = window;
    scrollTo({ left: 500, top: scrollY, behavior: 'instant' });
    const moved = scrollX;
    scrollTo({ left: scrollLeft, top: scrollY, behavior: 'instant' });
    return { moved, beyond: scrollWidth - clientWidth };
  });
  assert.deepEqual(got, { moved: 0, beyond: 0 }, `the page scrolls sideways ${what}`);
}

// Two boxes that meet may share a pixel through rounding.
const overlaps = (a, b) => a.left < b.right - 1 && a.right > b.left + 1 && a.top < b.bottom - 1 && a.bottom > b.top + 1;
/**
 * The first screen: the header, the title, what one can press, the line that says that one can scroll, and the ruby,
 * none over another. A low window scrolls, and there a much larger text may
 * stand on the ruby, which is dark behind it.
 */
function checkFirst(got, isLow, isLargeText = false) {
  const { viewport, title, buttons, hints, samples, items, ruby } = got;
  assert.deepEqual([title.length >= 2, samples.length, buttons.length, hints.length], [true, got.hasScripts ? SCHEMES.length : 0, ...(got.isFilm ? [1, 1] : [0, 0])], 'the title, with scripts the samples of the paints, and for the film its button and the line below it are there');
  const stone = { left: ruby.x - ruby.radius, right: ruby.x + ruby.radius, top: ruby.y - ruby.radius, bottom: ruby.y + ruby.radius };
  const parts = [['the ruby', stone], ...title.map((line) => ['the title', line]), ...buttons.map((button) => ['the button', button]), ...hints.map((hint) => ['the line on scrolling', hint]), ...samples.map((box) => ['a sample of paint', box]), ...items.map((box) => ['the header', box])];
  for (const [i, [what, part]] of parts.entries()) {
    if (!i && isLargeText) continue;
    if (i) assert.ok(part.left >= 0 && part.right <= viewport.client + 0.5, `${what} is cut at the edge of the screen (${part.left.toFixed(0)} to ${part.right.toFixed(0)})`);
    for (const [other, box] of parts.slice(i + 1)) assert.ok(!overlaps(part, box), `${what} and ${other} lie over each other`);
    // A paint that stands in the row of the button keeps its distance from it.
    for (const box of what === 'the button' ? samples : []) {
      if (box.top >= part.bottom || box.bottom <= part.top) continue;
      const space = Math.max(box.left - part.right, part.left - box.right);
      assert.ok(space >= 20, `a sample of the paints stands ${space.toFixed(1)} px beside the button, which is under 20`);
    }
    if (!isLow) assert.ok(part.bottom <= viewport.height, `${what} ends at ${part.bottom.toFixed(0)} px, below the first screen of ${viewport.height} px`);
  }
}

async function checkLayout(page, phone, shouldBeFilm = false) {
  const got = await measure(page), { viewport, header, footer, parts } = got;
  assert.equal(got.isFilm, shouldBeFilm, `the page ${shouldBeFilm ? 'is the film' : 'has its parts below each other'}`);
  checkFirst(got, false);
  await checkSideways(page, '');
  for (const edge of ['left', 'right']) assert.ok(Math.abs(footer[edge] - header[edge]) <= 1, `the footer and the header share the ${edge} edge`);
  assert.ok(got.left.length >= 3 + 2 * SCENES.length + shouldBeFilm, 'the logo, the title and the headings are measured');
  for (const [name, left] of got.left) assert.ok(Math.abs(left - header.left) <= 1.5, `"${name}" starts at ${left.toFixed(1)}, not at the common left edge ${header.left}`);
  for (const [name, least] of got.controls) assert.ok(least >= 24, `"${name}": a target of ${least} px, under 24`);
  if (shouldBeFilm) return assert.equal(Math.round(got.height - (footer.bottom - footer.top)), Math.round((WINDOWS + 1) * viewport.height), `the film is as long as ${WINDOWS} windows, and stays in the window until then`);
  // Every part has its pictures, which cover it, and nothing is between two of them.
  for (const [i, { name, left, top, bottom, right, pictures }] of parts.entries()) {
    assert.equal(pictures.length, i ? Object.keys(PANELS[name]).length : 1, `${name} has its pictures (panels.mjs)`);
    for (const picture of pictures) assert.ok(picture.left <= left + 0.5 && picture.right >= right - 0.5, `the picture of ${name} does not go from edge to edge`);
    // The photograph of the first screen goes over into the dark where the window is not high enough for it (home.css).
    // In a narrow window, the topics stand below the last picture.
    if (i) assert.ok(pictures[0].top <= top + 0.5 && pictures.at(-1).bottom >= (phone && name === 'hand' && got.topics ? got.topics : bottom) - 0.5, `the pictures of ${name} do not cover it`);
    if (i) assert.ok(Math.abs(top - parts[i - 1].bottom) <= 0.5, `there is something between ${parts[i - 1].name} and ${name}`);
  }
  const limit = HEIGHT[phone ? 'phone' : 'pc'];
  assert.ok(got.height <= limit, `the page is ${got.height} px high, over ${limit}`);
}

/** No word is cut at an edge of the window, or stands outside its part. */
async function checkCuts(page, what, parts = '.home-header, .part, .home-footer') {
  const cut = await page.evaluate((acts) => {
    const found = [], { clientWidth } = document.documentElement;
    for (const act of document.querySelectorAll(acts)) {
      const box = act.getBoundingClientRect(), walker = document.createTreeWalker(act, NodeFilter.SHOW_TEXT);
      for (let node = walker.nextNode(); node; node = walker.nextNode()) {
        const element = node.parentElement;
        if (!node.data.trim() || element.closest('.sr-only, .unseen, noscript, [hidden]') || !element.checkVisibility({ visibilityProperty: true })) continue;
        const range = document.createRange(), line = element.closest('.phrase'), name = element.closest('.site-title')?.getBoundingClientRect();
        range.selectNodeContents(node);
        // The name beside the logo goes to a second line where it has no room, and is not seen there (home.css).
        if (name && range.getBoundingClientRect().top >= name.bottom) continue;
        if (name && range.getBoundingClientRect().bottom > name.bottom + 2) found.push(`the lower edge of "${node.data.trim()}" beside the logo`);
        // The room that a face leaves before the first letter of a line is taken back (home.css).
        const taken = line ? parseFloat(getComputedStyle(line).marginLeft) : 0;
        for (const { left, right, top, bottom, width } of range.getClientRects()) {
          if (width > 1 && (left - taken < -1 || right > clientWidth + 1 || top < box.top - 4 || bottom > box.bottom + 4)) found.push(`"${node.data.trim()}" of ${act.className}`);
        }
      }
    }
    return found;
  }, parts);
  assert.deepEqual(cut, [], `a word is cut ${what}`);
}
/** What a part of the page says, what one can press there, the header and the round buttons do not lie over each other. */
async function checkApart(page, name, what) {
  const { over, count } = await page.evaluate((part) => {
    const shown = (q) => [...document.querySelectorAll(q)].filter((el) => el.checkVisibility({ visibilityProperty: true, opacityProperty: true })).map((el) => {
      const range = document.createRange(), isLine = el.matches('.phrase, p span');
      range.selectNodeContents(el);
      const { left, right, top, bottom } = (isLine ? range : el).getBoundingClientRect();
      return { name: el.textContent.trim().slice(0, 24) || el.getAttribute('aria-label') || el.className, left, right, top, bottom };
    });
    const own = `.part[data-words="${part}"]`, boxes = shown(`${own} .phrase, ${own} :is(.pill, .topics button), ${own} .more > span, .rounds[data-away] button, .home-header > *`), found = [];
    boxes.forEach((a, i) => { for (const b of boxes.slice(i + 1)) if (a.left < b.right - 1 && a.right > b.left + 1 && a.top < b.bottom - 1 && a.bottom > b.top + 1) found.push(`${a.name} and ${b.name}`); });
    return { over: found, count: boxes.length };
  }, name);
  assert.ok(count >= 4, `${name} ${what} has ${count} things to compare`);
  assert.deepEqual(over, [], `in ${name}, these lie over each other ${what}`);
}

/** The logo, the links and the button of the header stand beside each other, also when the root has a larger text. */
async function checkHeader(page, what, least) {
  const { width, items } = await page.evaluate(() => ({
    width: document.documentElement.clientWidth,
    items: [...document.querySelectorAll('.site-header > *, button.site-menu-button, .home-header > *')].filter((el) => el.checkVisibility()).map((el) => {
      const { left, right } = el.getBoundingClientRect();
      return { name: el.className.split(' ')[0], left, right };
    }),
  }));
  assert.ok(items.length >= least, `${what}: the header holds ${items.length} things`);
  for (const [i, { name, left, right }] of items.entries()) {
    assert.ok(left >= 0 && right <= width + 0.5, `${what}: "${name}" is cut at the edge of the header`);
    for (const other of items.slice(i + 1)) assert.ok(right <= other.left + 1 || left >= other.right - 1, `${what}: "${name}" lies over "${other.name}" in the header`);
  }
}

// ---- The first screen ----
// What a clock or the scroll position moves, and the layers of the lights
// after the load that are there
const animations = (page) => page.evaluate(() => document.getAnimations().map((a) => {
  const { endTime, iterations } = a.effect.getComputedTiming(), target = a.effect.target;
  const isLight = !!target.closest('.photo[data-paint]');
  return { isCalled: a instanceof CSSAnimation, clock: a.timeline instanceof DocumentTimeline, isLight, isFall: !!target.closest('.fall[data-paint]'), end: Number(endTime), iterations, target: `${target.tagName} ${target.className}` };
}));
// The light that runs down on the first screen is the one thing that does not end by itself.
const others = async (page) => (await animations(page)).filter(({ isFall }) => !isFall);
const layers = (page) => page.evaluate(() => {
  const lit = document.querySelector('.photo .lit'), image = lit.querySelector('img'), style = getComputedStyle(lit), blurred = getComputedStyle(document.querySelector('.photo'), '::before');
  return {
    isBlurredOver: 'film' in document.documentElement.dataset && blurred.display !== 'none' && blurred.opacity !== '0',
    extra: [...document.querySelectorAll('.photo > :not(.lit, noscript)')].filter((element) => element.checkVisibility()).length,
    isWhole: style.visibility === 'visible' && style.maskImage === 'none' && style.opacity === '1' && image.complete && image.naturalWidth > 0,
    // That one can scroll is said when one can: when all pictures of the way are there.
    dim: [...document.querySelectorAll(`.see :is(h1, .phrase, .watch, .schemes${document.documentElement.dataset.loading === '' ? '' : ', .scroll'})`)].filter((element) => getComputedStyle(element).opacity !== '1').length,
  };
});
const FINISHED = { isBlurredOver: false, extra: 0, isWhole: true, dim: 0 };

/** The red light in the photograph, down from the lens below the ruby: where it begins, in px of the window. The words are away meanwhile. */
async function lensIn(page) {
  await page.waitForFunction(() => document.documentElement.dataset.lights === 'done', null, { timeout: 20_000 }); // Until then it can be the small blurred one.
  const { x, from } = await page.evaluate(() => {
    const photo = document.querySelector('.photo'), { left, top } = getComputedStyle(photo), { width, height } = photo.getBoundingClientRect();
    return { x: Math.round(parseFloat(left)), from: Math.round(parseFloat(top) + height * (width < height ? 0.09 : 0.15)) }; // The ruby is red, too.
  });
  const style = await page.addStyleTag({ content: '.see > *, .home-header { visibility: hidden !important; }' });
  const { data, info: { width, height, channels } } = await sharp(await page.screenshot({ scale: 'css' })).raw().toBuffer({ resolveWithObject: true });
  await style.evaluate((element) => element.remove());
  const isRed = (y) => { for (let i = (y * width + x - 3) * channels, end = i + 7 * channels; i < end; i += channels) if (data[i] - Math.max(data[i + 1], data[i + 2]) > 70) return true; return false; };
  let first = from, longest = [0, 0];
  for (let y = from; y <= height; y++) if (y === height || !isRed(y)) { if (y - first > longest[1] - longest[0]) longest = [first, y]; first = y + 1; }
  return longest[0];
}

/** All pictures of the way are there, and one can go down. */
const isOpen = (page) => page.waitForFunction(() => !('loading' in document.documentElement.dataset), null, { timeout: 30_000 }).catch(() => assert.fail('the first screen waits for ever'));
/** What leads down: a light runs from the lens below the ruby to the lower edge of the window, on the red light there, and moves nothing else. */
async function checkFall(page) {
  if (!await page.evaluate(() => document.querySelector('.fall').getClientRects().length)) { // no room for it beside the button
    await page.waitForFunction(() => document.documentElement.dataset.lights === 'done', null, { timeout: 20_000 });
    return assert.deepEqual(await animations(page), [], 'a light that is not there runs on');
  }
  await page.waitForFunction(() => document.querySelector('.fall .runs').getAnimations().length, null, { timeout: 10_000 }).catch(() => assert.fail('no light runs down'));
  const { runs, ways, box, isStill, height } = await page.evaluate(() => {
    const at = (element) => { const { left, top, right, bottom } = element.getBoundingClientRect(); return [left, top, right, bottom]; }, fall = document.querySelector('.fall'), light = fall.querySelector('.runs'), runs = light.getAnimations();
    const places = () => [...document.querySelectorAll('.see :is(h1, .watch, .schemes, .scroll)')].map(at).join(' '), before = places(), ways = [];
    for (const share of [0.1, 0.3, 0.5, 0.7]) {
      for (const run of runs) { const { delay, duration } = run.effect.getTiming(); run.pause(); run.currentTime = delay + share * duration; }
      ways.push(at(light)[3]);
    }
    const isStill = before === places();
    for (const run of runs) run.play();
    const NOT_MOVED = ['offset', 'computedOffset', 'easing', 'composite'];
    return { runs: runs.map(({ effect }) => [effect.getTiming().iterations === Infinity, Object.keys(effect.getKeyframes()[0]).filter((name) => !NOT_MOVED.includes(name)).join()]), ways, box: at(fall), isStill, height: innerHeight };
  });
  assert.deepEqual(runs, [[true, 'transform']], 'one light runs down, again and again, and only its place changes');
  assert.ok(isStill, 'the light that runs down moves something else');
  assert.ok(ways.every((way, n) => !n || way > ways[n - 1] + 10), `the light does not run down: ${ways.map(Math.round)}`);
  const lens = await lensIn(page);
  assert.ok(Math.abs(box[1] - lens) <= 12, `the light begins ${Math.round(box[1])} px below the upper edge of the window, and the lens is at ${lens}`);
  if (height >= 560) assert.ok(box[3] >= height - 1, `the light ends ${Math.round(box[3])} px below the upper edge of the window, which is ${height} px high`);
}
/** The first thing that a reader does ends it, after one more way to the edge. */
async function checkFallEnds(page, act) {
  await act();
  await page.waitForFunction(() => !document.getAnimations().length, null, { timeout: 6000 }).catch(() => assert.fail('a light goes on although the reader has done something'));
}

async function checkMotion(page, isCalm) {
  if (isCalm) {
    await page.waitForFunction(() => document.querySelector('.photo .lit img').complete);
    await page.waitForTimeout(300);
    assert.deepEqual(await animations(page), [], 'reduced motion stops every animation');
    assert.deepEqual(await layers(page), FINISHED, 'reduced motion shows the finished picture');
    return;
  }
  await page.waitForFunction(() => document.documentElement.dataset.lights === 'on');
  const moving = (await animations(page)).filter(({ isCalled }) => isCalled); // not a color that comes with the styles
  assert.ok(moving.length >= 2, `a light passes over the photograph after the load (${moving.length} animations)`);
  for (const a of moving) assert.ok(a.clock && (a.isLight || a.isFall) && a.iterations === 1 && a.end <= MOTION_END, `the light is on the photograph only, runs once and for ${MOTION_END} ms at most: ${JSON.stringify(a)}`);
  assert.equal((await layers(page)).dim, 0, 'the words of the first screen do not wait for the light');
  await isOpen(page);
  await page.waitForTimeout(MOTION_END);
  // A processor that imitates a graphics processor makes the programs of the film meanwhile, and holds the frames up.
  for (let i = 0; i < 10 && (await others(page)).length; i++) await page.waitForTimeout(MOTION_END / 10);
  assert.deepEqual(await others(page), [], 'nothing moves on its own when the light has passed, but the one that runs down');
  await checkFall(page);
  await checkFallEnds(page, () => page.keyboard.press('Shift'));
  assert.deepEqual(await layers(page), FINISHED, 'the light ends in the finished photograph, with all of the words');
}

/** Where the words of the first screen are, and how large */
const wordsAt = (page) => page.evaluate(() => [...document.querySelectorAll('.home-header a, .home-header button, .see :is(.phrase, .watch span, .scroll)')].map((element) => {
  const range = document.createRange();
  range.selectNodeContents(element);
  const { left, width, height } = range.getBoundingClientRect();
  return [element.textContent.trim(), ...[left, width, height].map((n) => Math.round(n * 10) / 10)].join(' ');
}));

/**
 * What one sees when only the HTML of the page is there: the whole first screen, and no word of a later part. The page is one
 * on a system without Hiragino Sans, which has the letters from the site: they are those of the first paint already.
 */
async function checkFirstPaint(page, url) {
  await page.route(({ pathname }) => pathname.endsWith('/'), async (route) => {
    const response = await route.fetch();
    await route.fulfill({ response, body: (await response.text()).replaceAll(/"?Hiragino Sans"?,/g, '') });
  });
  let release;
  const wait = new Promise((resolve) => { release = resolve; });
  await page.route(({ pathname }) => /\.\w+$/.test(pathname), async (route) => { await wait; await route.continue(); });
  await page.goto(url, { waitUntil: 'commit' });
  await page.waitForFunction(() => performance.getEntriesByName('first-contentful-paint').length > 0, null, { timeout: 5000, polling: 50 }).catch(() => assert.fail('the first paint waits for another file than the HTML'));
  const got = await page.evaluate(() => {
    const isSeen = (element) => element.checkVisibility({ visibilityProperty: true, opacityProperty: true }), photo = getComputedStyle(document.querySelector('.photo'), '::before');
    return {
      missing: [...document.querySelectorAll('.see :is(h1, .phrase, .watch, .schemes)')].filter((element) => !isSeen(element) || getComputedStyle(element).opacity !== '1' || getComputedStyle(element).maskImage !== 'none').length,
      others: [...document.querySelectorAll('.part:not(.see) :is(.phrase, button, a)')].filter(isSeen).map((element) => element.textContent.trim()),
      isBlurredThere: photo.display !== 'none' && photo.backgroundImage.startsWith('url("data:'),
    };
  });
  assert.deepEqual(got, { missing: 0, others: [], isBlurredThere: true }, 'the first paint has the title, the button and the paints over the small photograph, and no word of a later part');
  const letters = await wordsAt(page);
  assert.deepEqual(await page.evaluate(() => [...document.fonts].filter(({ family }) => family.includes('ngx Sans First')).map(({ status }) => status)), ['loaded', 'loaded'], 'the letters of the first screen are not there in the first paint');
  release();
  await page.waitForFunction(() => window.ngxHome.film && document.documentElement.dataset.lights === 'done', null, { timeout: 15_000 });
  assert.deepEqual(await layers(page), FINISHED, 'the photograph takes the place of the small one');
  await page.evaluate(() => document.fonts.ready);
  assert.deepEqual(await wordsAt(page), letters, 'the words of the first screen change their size after the first paint');
  // Search engines ask Chrome when the largest picture is there. One that comes from an opacity of 0 counts at its next paint only.
  if (page.context().browser().browserType() !== chromium) return;
  const { isPhotograph, late } = await page.evaluate(() => new Promise((resolve) => {
    new PerformanceObserver((list) => {
      const { element, startTime, loadTime } = list.getEntries().at(-1);
      resolve({ isPhotograph: Boolean(element?.closest('.photo')), late: startTime - loadTime });
    }).observe({ type: 'largest-contentful-paint', buffered: true });
  }));
  // In a wide window it can be the title, which is there from the first paint on.
  assert.ok(isPhotograph || page.viewportSize().width > 700, 'what counts as the largest part of the first screen');
  // Half a second goes to the small blurred one, which gives way to it, and more on a busy machine.
  if (isPhotograph) assert.ok(late < 1500, `the photograph counts as shown ${Math.round(late)} ms after it has come, at most 1500`);
}

/** Each sample gives the engine its paint, and the photograph stays the one of the choice. */
async function checkPaints(page) {
  for (const scheme of [...SCHEMES.slice(1), SCHEMES[0]]) {
    await page.locator('.schemes label', { has: page.locator(`input[value="${scheme}"]`) }).click();
    await page.waitForFunction((name) => {
      const images = [...document.querySelectorAll('.photo .lit img')];
      return images.length === 1 && images[0].complete && images[0].currentSrc.includes(`-${name}-`) && !document.querySelector('.photo :is(.passes, .next)');
    }, scheme, { timeout: 8000 }).catch(() => assert.fail(`the photograph does not get the paint ${scheme}`));
    assert.equal(await page.evaluate(() => document.documentElement.dataset.scheme), scheme);
  }
}

// ---- The parts below each other ----
async function checkPictures(page) {
  for (const picture of await page.locator('.panel').all()) {
    await picture.scrollIntoViewIfNeeded();
    await picture.locator('img').evaluate((image) => image.decode());
  }
  for (const { name, pictures } of (await measure(page)).parts) assert.ok(pictures.every(({ isThere }) => isThere), `the pictures of ${name} are there`);
  await page.evaluate(() => scrollTo({ top: 0, behavior: 'instant' }));
}

/** A printed page has the words, dark on white, and no picture. */
async function checkPrint(page) {
  await page.emulateMedia({ media: 'print' });
  const got = await page.evaluate(() => {
    const words = [...document.querySelectorAll('.home h1 .phrase, .scene h2 .phrase, .home-versions a, .home-footer nav a')];
    return {
      painted: [...document.querySelectorAll('.home [data-paint], .home :is(button, input, [data-app]), .schemes, .handover, .more, .card, .home-header .pill')].filter((el) => el.checkVisibility()).map((el) => el.className || el.tagName),
      count: words.length,
      lost: words.filter((el) => !el.checkVisibility({ opacityProperty: true, visibilityProperty: true }) || getComputedStyle(el).maskImage !== 'none').map((el) => el.textContent),
      light: words.filter((el) => getComputedStyle(el).color !== 'rgb(0, 0, 0)').map((el) => el.textContent),
      height: document.documentElement.scrollHeight, beyond: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    };
  });
  await page.emulateMedia({ media: 'screen' });
  assert.deepEqual(got.painted, [], 'a printed page has no picture and nothing to press');
  assert.ok(got.count >= 18, `the words of a printed page are looked at (${got.count})`);
  assert.deepEqual([got.lost, got.light], [[], []], 'a printed page has its words, dark on white');
  assert.ok(got.height < 1700 && got.beyond === 0, `a printed page has no empty parts (${got.height} px), and no word beyond its edge`);
}

/** Text of twice the size from the start, as a reader has set it in the browser */
const enlarge = (page) => page.route((url) => url.pathname.endsWith('/'), async (route) => {
  const answer = await route.fetch();
  await route.fulfill({ response: answer, body: (await answer.text()).replace('<head>', '<head><style>:root { font-size: 200% !important }</style>') });
});

/** With the colors of the system, the samples keep their paints, and what is opened has an edge. */
async function checkForcedColors(page) {
  await page.emulateMedia({ forcedColors: 'active' });
  const got = await page.evaluate(() => {
    const edge = (q) => { const s = getComputedStyle(document.querySelector(q)); return ['borderTop', 'outline'].some((line) => parseFloat(s[`${line}Width`]) > 0 && s[`${line}Style`] !== 'none'); };
    return { paints: [...document.querySelectorAll('.schemes i')].filter((el) => getComputedStyle(el).backgroundImage.includes('samples')).length, without: ['.paper', '.home-header .pill', '.try'].filter((q) => !edge(q)) };
  });
  await page.emulateMedia({ forcedColors: 'none' });
  assert.equal(got.paints, SCHEMES.length, 'the samples of the paints are lost with forced colors');
  assert.deepEqual(got.without, [], 'with forced colors, these have no edge');
}

/**
 * The words against what is behind them. Every line is read where it is whole
 * in the window, below the header. Those of the film on its way are read by
 * check-home-film.mjs.
 */
async function checkContrast(page, parts) {
  const { width, height } = page.viewportSize(), weak = [];
  for (const [part, edge] of parts) {
    let left = (await page.evaluate(linesOf, { parts: part })).map((_, i) => i);
    assert.ok(left.length >= 2, `${part} has ${left.length} lines of words`);
    while (left.length) {
      const { text, top } = (await page.evaluate(linesOf, { parts: part }))[left[0]];
      await page.locator(part).first().evaluate((el, by) => { (el.closest('.card') ?? document.documentElement).scrollTop += by; }, Math.floor(top - edge));
      await rests(page);
      const lines = await page.evaluate(linesOf, { parts: part });
      const read = left.filter((i) => lines[i].top >= edge - 1 && lines[i].top + lines[i].height <= height);
      assert.ok(read.length, `${part}: "${text}" cannot be read whole in the window`);
      // Without scripts, addStyleTag waits for good.
      const hidden = await page.evaluateHandle((content) => { const style = document.createElement('style'); style.textContent = content; document.head.append(style); return style; }, 'body :not([data-paint], [data-paint] *) { color: transparent !important; text-decoration-color: transparent !important; transition: none !important } .icon, .ring { visibility: hidden !important }');
      const png = await page.screenshot({ scale: 'css' });
      await hidden.evaluate((element) => element.remove());
      const measured = await contrasts(png, read.map((i) => lines[i]));
      assert.equal(measured.length, read.length, `${part}: every line that is read has something behind it`);
      for (const { text: words, contrast } of measured) if (contrast < 4.5) weak.push(`${contrast.toFixed(2)} for "${words}" of ${part}`);
      left = left.filter((i) => !read.includes(i));
    }
  }
  assert.deepEqual(weak, [], `the contrast of these words with what is behind them is under 4.5 at ${width}x${height}`);
}

// ---- The asks ----
const OPEN = ':is(:popover-open, [data-open])'; // ask.js opens with an attribute where a browser has no popovers
const MORE = 'One <b>gateway</b> & 3 keys';
const WAYS = ['click', 'Enter', 'Space'];
/** Two frames later: until everything stands where the last press has put it. Without scripts, a page calls nothing back, so a short while has to do. */
const rests = (page) => Promise.race([page.evaluate(() => new Promise((resolve) => { requestAnimationFrame(() => requestAnimationFrame(resolve)); })), ...(page.hasNoScripts ? [page.waitForTimeout(150)] : [])]);
const pillOf = (page) => page.locator('.home-header .pill');
/** The button of the header is quiet, and its words can be read with the pointer on it as well: the white buttons have other colors. */
async function checkPointer(page) {
  await pillOf(page).hover();
  await rests(page);
  const lines = await page.evaluate(linesOf, { parts: '.home-header .pill' }), hidden = await page.addStyleTag({ content: '.home-header .pill { color: transparent !important; }' });
  const measured = await contrasts(await page.screenshot({ scale: 'css' }), lines);
  await hidden.evaluate((element) => element.remove());
  assert.ok(measured.length > 0, 'the button of the header has words');
  for (const { text, contrast } of measured) assert.ok(contrast >= 4.5, `with the pointer on it, "${text}" in the header has a contrast of ${contrast.toFixed(2)}`);
  await page.mouse.move(0, 0);
}
/** The button of the header opens the list of all topics. Some of them stand at the end of the page as well. */
const othersOf = (page) => pillOf(page), lineOf = (page, name) => page.locator(`#card-others [data-open="${name}"]`), topicOf = (page, name) => page.locator(`.topics [data-open="${name}"]`);
const titleOf = (lang, name) => (name === 'words' ? HOME[lang].own : ASKS[lang][name].topic);
// Notes what the page gives to the clipboard, which only Chromium lets a program read, and to another app.
const noteCopies = (page) => page.evaluate(() => {
  const own = navigator.clipboard.writeText.bind(navigator.clipboard);
  navigator.clipboard.writeText = (text) => { window.copied = text; return own(text); };
  if (navigator.share) navigator.share = ({ text }) => { window.shared = text; return Promise.resolve(); };
});
const refuse = (page) => page.evaluate(() => { navigator.clipboard.writeText = () => Promise.reject(new Error('refused')); });
/** The places of everything on a card and of the page behind it, which a copy must not move */
const places = (page) => page.evaluate((open) => {
  const place = (el) => { const { left, top, width, height } = el.getBoundingClientRect(); return [left, top, width, height].map((x) => x.toFixed(1)); };
  const parts = document.querySelectorAll(`.card${open} *, .home-header, .home-header > *, .part, .handover > *, .rounds button, .home-footer`);
  return JSON.stringify([scrollY, document.documentElement.scrollHeight, ...[...parts].filter((el) => el.checkVisibility()).map((el) => [el.className || el.tagName, ...place(el)])]);
}, OPEN);
/** Presses a button with the mouse or with a key */
async function press(page, button, way = 'click') {
  if (way === 'click') return button.click();
  await button.focus();
  await page.keyboard.press(way);
}

/** The button of a card: its text is copied to the letter, the button and a screen reader say so, and nothing moves. */
async function checkCopied(page, engine, { card, way, text, lang, when }) {
  const button = card.locator('[data-copy]'), { copied } = HOME[lang];
  await page.waitForFunction(() => !document.getAnimations().length); // The card has come to its place.
  const before = await places(page);
  await alone(async () => {
    await page.evaluate(() => { window.copied = null; });
    await press(page, button, way);
    await page.waitForFunction(() => window.copied !== null, null, { timeout: 3000 }).catch(() => assert.fail(`${when}: nothing is copied`));
    assert.equal(await page.evaluate(() => window.copied), text, `${when}: the copied text`);
    if (engine === chromium) assert.equal(await page.evaluate(() => navigator.clipboard.readText()), text, `${when}: the text on the clipboard`);
  });
  await page.waitForFunction(([el, label]) => el.textContent.trim() === label && document.getElementById('ask-status').textContent === label, [await button.elementHandle(), copied], { timeout: 3000 }).catch(() => assert.fail(`${when}: the button and the status do not say that the text is copied`));
  const [was, is] = [before, await places(page)].map((all) => JSON.parse(all));
  assert.deepEqual(is.filter((one, i) => JSON.stringify(one) !== JSON.stringify(was[i])), [], `${when}: a press moves something`);
}
/** The ways to go on with a text: the round button sends it to an app on a phone, and elsewhere puts the links to two apps into the place of the copy button. */
async function checkWays(page, card, text, when) {
  const links = card.locator('[data-app]'), send = card.locator('[data-share]'), rowNow = () => card.locator('.card-actions').evaluate((row) => {
    const box = (el) => { const { left, right, top, bottom } = el.getBoundingClientRect(); return [left, right, top, bottom].map(Math.round); }, can = (el) => !el.closest('[inert]') && getComputedStyle(el.closest('.apps') ?? el).opacity === '1';
    const [copy, first, last, round] = ['[data-copy]', '[data-app]:first-child', '[data-app]:last-child', '[data-share]'].map((part) => row.querySelector(part));
    return { can: [can(copy), can(first) && can(last)], edges: [box(copy), [box(first)[0], box(last)[1], ...box(first).slice(2)]], row: box(row), round: box(round), isOpen: round.getAttribute('aria-expanded') };
  });
  assert.deepEqual(await links.evaluateAll((all) => all.map((link) => link.href)), [claudeLink, codexLink].map((link) => link(text)), `${when}: the links to an app hand over the same text`);
  const canSend = await page.evaluate(() => 'share' in navigator && !matchMedia('(min-width: 641px) and (hover: hover)').matches), before = await rowNow();
  assert.deepEqual(before.can, [true, false], `${when}: the copy button is there at first, and the apps are not`);
  assert.ok(before.edges[0][0] === before.row[0] && before.round[1] === before.row[1] && before.round[2] === before.edges[0][2] && before.round[3] === before.edges[0][3] && before.round[1] - before.round[0] === before.round[3] - before.round[2], `${when}: the two buttons do not fill their row: ${JSON.stringify(before)}`);
  await send.click();
  if (canSend) return assert.equal(await page.evaluate(() => window.shared), text, `${when}: the text that is sent`);
  await page.waitForTimeout(300);
  const after = await rowNow();
  assert.deepEqual([after.can, after.edges[1], after.round, after.isOpen, before.isOpen], [[false, true], before.edges[0], before.round, 'true', 'false'], `${when}: the apps are not where the copy button was`);
  await send.click();
  await page.waitForTimeout(300);
  assert.deepEqual((await rowNow()).can, [true, false], `${when}: the copy button does not come back`);
}

/** What is open, as the page and the browser's history have it, what cannot be reached, and where the reader is */
const stateOf = (page) => page.evaluate((open) => ({
  open: [...document.querySelectorAll('.card')].filter((card) => card.matches(open)).map((card) => card.id.slice(5)).join() || 'nothing',
  step: history.state?.card?.slice(5) ?? 'nothing',
  behind: ['.site-skip-link', '.home-header', 'main', '.home-footer'].map((part) => Boolean(document.querySelector(part).closest('[inert]'))),
  scroll: Math.round(scrollY),
}), OPEN);
/** Waits until this card is open, or nothing, in the page and in its step of the browser's history, and nothing behind it can be reached. */
async function expectOpen(page, what, when, scrolled) {
  let state;
  for (let i = 0; i < 60; i++) {
    state = await stateOf(page);
    if (state.open === what && state.step === what && state.behind.every((isInert) => isInert === (what !== 'nothing'))) break;
    await page.waitForTimeout(50);
  }
  assert.deepEqual([state.open, state.step], [what, what], `${when}: the open card, and the step of the browser`);
  assert.deepEqual(state.behind, Array(4).fill(what !== 'nothing'), `${when}: whether the skip link, the header, the page and the footer are out of reach`);
  await rests(page);
  await rests(page);
  state = await stateOf(page);
  if (scrolled !== undefined) assert.ok(Math.abs(state.scroll - scrolled) <= 1, `${when}: the page goes from ${scrolled} to ${state.scroll} px`);
}
/** The ways to close a card */
const CLOSE = {
  'its button': (page) => page.locator(`.card${OPEN} .shut-card`).click(),
  Escape: (page) => page.keyboard.press('Escape'),
  'the step back': (page) => page.goBack(),
  'a press beside it': (page) => page.mouse.click(4, page.viewportSize().height / 2),
};
const CLOSES = Object.keys(CLOSE);
const hasFocus = (page, locator, when) => locator.elementHandle()
  .then((element) => page.waitForFunction((el) => el === document.activeElement, element, { timeout: 2000 }))
  .catch(() => assert.fail(`${when}: the focus does not come back to what was pressed`));

/**
 * A button opens the card of its ask: the reader sees the text, copies it or goes on with it, and is where they were
 * when the card closes. From the list, the card takes the place of the list, and the reader comes back to the page.
 */
async function checkCard(page, engine, { open, name, lang, way = 'click', close = CLOSES[0], text = askText(lang, name), isListed = false, when }) {
  const card = page.locator(`#card-${name}`), back = isListed ? othersOf(page) : open;
  if (isListed) await othersOf(page).scrollIntoViewIfNeeded();
  else await open.scrollIntoViewIfNeeded();
  await rests(page);
  const { scroll: scrolled } = await stateOf(page);
  if (isListed) {
    await othersOf(page).click();
    await expectOpen(page, 'others', `${when}: the list`, scrolled);
  }
  await press(page, open, way);
  await expectOpen(page, name, `${when}: its card`, scrolled);
  assert.ok(await card.evaluate((el) => el.contains(document.activeElement)), `${when}: the focus is on the card`);
  assert.equal(await card.locator('.ask-text').textContent(), text, `${when}: the text on the card`);
  await checkCopied(page, engine, { card, way, text, lang, when });
  await checkWays(page, card, text, when);
  await CLOSE[close](page);
  await expectOpen(page, 'nothing', `${when}: its card, then ${close}`, scrolled);
  await hasFocus(page, back, `${when}: its card, then ${close}`);
}

/** The buttons that hand over an ask: those below the answers of the scenes, and the topics at the end */
async function checkButtons(page, engine, lang) {
  assert.equal(await pillOf(page).getAttribute('role'), 'button', 'with scripts, the link of the header is a button');
  for (const [i, [scene, name]] of Object.entries(SCENE_ASKS).entries()) await checkCard(page, engine, { open: page.locator(`.scene-${scene} .try`), name, lang, way: WAYS[i], close: CLOSES[3 - i], when: `the button of ${scene}` });
  assert.deepEqual(await page.locator('.topics button').allTextContents(), TOPICS.map((name) => titleOf(lang, name)), 'the topics at the end');
  for (const [i, name] of TOPICS.entries()) await checkCard(page, engine, { open: topicOf(page, name), name, lang, way: WAYS[i % 3], close: CLOSES[i % 4], when: `the topic ${name}` });
}
/** The list of all topics: each line opens its card. */
async function checkList(page, engine, lang) {
  await othersOf(page).click();
  await expectOpen(page, 'others', 'the list');
  const lines = page.locator('#card-others [data-open]');
  assert.deepEqual(await lines.allTextContents(), LIST.map((name) => titleOf(lang, name)), 'the lines of the list');
  assert.ok((await lines.evaluateAll((all) => all.map((el) => el.getBoundingClientRect().height))).every((height) => height >= 44), 'the lines of the list are high enough for a finger');
  await CLOSE.Escape(page);
  await expectOpen(page, 'nothing', 'the list, then Escape');
  await hasFocus(page, othersOf(page), 'the list, then Escape');
  for (const [i, name] of LIST.entries()) await checkCard(page, engine, { open: lines.nth(i), name, lang, isListed: true, way: WAYS[i % 3], close: CLOSES[i % 4], when: `the ask ${name} of the list` });
}
/** Opens the card of an ask from the list, whatever is on the screen */
async function openFromList(page, name, when) {
  await othersOf(page).click();
  await expectOpen(page, 'others', `${when}: the list`);
  await lineOf(page, name).click();
  await expectOpen(page, name, when);
}
/**
 * A reader changes the text on a card: what is copied, sent and opened in an app is the changed one, also when the card is
 * opened again. In the text of a fault, one line more at its end; in that for the reader's own words, the line for them,
 * where the first press takes what stands there.
 */
async function checkChange(page, engine, lang) {
  const lines = askText(lang, 'words').split('\n'), OWN = 2;
  for (const [name, changed, write] of [
    ['debug', `${askText(lang, 'debug')}\n${MORE}`, async (field) => {
      await field.evaluate((el) => {
        el.focus();
        getSelection().selectAllChildren(el);
        getSelection().collapseToEnd();
      });
      await page.keyboard.press('Enter');
    }],
    ['words', lines.with(OWN, MORE).join('\n'), async (field) => {
      await field.locator('.goal').click();
      assert.equal(await page.evaluate(() => getSelection().toString()), lines[OWN], 'a press on the line for the own words of the reader takes what stands there');
    }],
  ]) {
    const card = page.locator(`#card-${name}`), when = `a changed text of ${name}`;
    await openFromList(page, name, when);
    await write(card.locator('.ask-text'));
    await page.keyboard.type(MORE);
    await checkCopied(page, engine, { card, text: changed, lang, when });
    await checkWays(page, card, changed, when);
    await CLOSE.Escape(page);
    await expectOpen(page, 'nothing', `${when}, closed`);
    await openFromList(page, name, `${when}, opened again`);
    await checkCopied(page, engine, { card, text: changed, lang, when: `${when}, opened again` });
    await CLOSE['the step back'](page);
    await expectOpen(page, 'nothing', `${when}, closed again`);
  }
}
/** The link to the page that an agent reads can be followed from a card, also where the text can be changed. */
async function checkPageLink(page, lang) {
  await page.route(`${SITE_URL}/**`, (route) => route.fulfill({ contentType: 'text/plain', body: 'a page of the documentation' }));
  await openFromList(page, 'route', 'the card with a link');
  const link = page.locator('#card-route .page a'), href = await link.getAttribute('href');
  assert.ok(askText(lang, 'route').includes(href));
  const { x, y } = await link.evaluate((el) => { const { left, top, width, height } = [...el.getClientRects()].at(-1); return { x: left + width / 2, y: top + height / 2 }; });
  await page.mouse.click(x, y);
  await page.waitForURL(href, { timeout: 3000 }).catch(() => assert.fail('a click on the link of a card does not open its page'));
}

/** A browser that refuses the clipboard: the text stays selected on the card, and a screen reader is told so. */
async function checkRefused(page, lang) {
  await refuse(page);
  const name = FIRST, card = page.locator(`#card-${name}`), when = 'a refused clipboard';
  await openFromList(page, name, when);
  await card.locator('[data-copy]').click();
  await page.waitForFunction(() => getSelection().toString(), null, { timeout: 3000 }).catch(() => assert.fail(`${when}: nothing is selected`));
  // The lines may stand further apart than those of the text.
  const [selected, want] = [await page.evaluate(() => getSelection().toString()), askText(lang, name)].map((words) => words.replace(/\s/g, ''));
  assert.equal(selected, want, `${when}: the text to copy by hand is selected`);
  assert.equal(await page.locator('#ask-status').textContent(), HOME[lang].select, `${when}: the status for a screen reader`);
  assert.equal(await card.locator('[data-copy]').textContent(), HOME[lang].copy, `${when}: the button says that something has been copied`);
  await page.keyboard.press('Escape');
  await expectOpen(page, 'nothing', when);
  await hasFocus(page, pillOf(page), when);
}

/**
 * A card is a step of its own in the browser's history: it is open at that
 * step and closed at every other one, however the reader comes there. What
 * closes leaves the page where it was, also after the reader has read on.
 */
async function checkSteps(page, start, url) {
  const goDown = async (top) => { await page.evaluate((y) => scrollTo({ top: y, behavior: 'instant' }), top); await rests(page); };
  const open = () => openFromList(page, FIRST, 'a card');
  const reaches = {
    'a step forward': async () => { await CLOSE['its button'](page); await expectOpen(page, 'nothing', 'closed'); await page.goForward(); },
    'the page loaded again': () => page.reload(),
    'another page and a step back': async () => { await page.goto(start); await page.goBack(); await page.waitForURL(url); },
  };
  for (const [i, [how, reach]] of Object.entries(reaches).entries()) {
    const when = `a card, ${how}`, close = CLOSES[i];
    await page.goto(start);
    await page.goto(url);
    await goDown(700);
    await open();
    await expectOpen(page, FIRST, `${when}, before it`);
    await reach();
    await expectOpen(page, FIRST, when);
    await CLOSE[close](page);
    await expectOpen(page, 'nothing', `${when}, then ${close}`, 700);
    await goDown(1600);
    await open();
    await expectOpen(page, FIRST, `${when}, further down`);
    await CLOSE[close](page);
    await expectOpen(page, 'nothing', `${when}, further down, then ${close}`, 1600);
    await page.goBack();
    await page.waitForURL(start);
  }
}

/** From the first screen to a copied text and back, and to one of the list, with the keyboard alone */
async function checkKeyboard(page, engine, lang) {
  // WebKit goes to links with this key only.
  const next = () => page.keyboard.press(engine === webkit ? 'Alt+Tab' : 'Tab', { delay: 60 });
  const at = () => page.evaluate(() => {
    const el = document.activeElement;
    return el === document.body ? 'nowhere' : el.matches('.home-header .pill') ? 'the button of the header' : el.matches('.try') ? `the button of ${el.closest('.part').dataset.words}` : el.matches('.topics button') ? `the topic ${el.dataset.open}`
      : el.matches('.other-asks button') ? `the line ${el.dataset.open}` : el.matches('[data-copy]') ? 'the button that copies' : el.closest('.card') ? 'the card' : el.className || el.tagName;
  });
  const goTo = async (name, most = 25) => {
    for (let i = 0; i < most; i++) {
      await next();
      if (await at() === name) return;
    }
    assert.fail(`the Tab key does not reach ${name}, but ${await at()}`);
  };
  const copies = (key, name) => alone(async () => {
    await page.keyboard.press(key);
    await page.waitForFunction((text) => window.copied === text, askText(lang, name), { timeout: 3000 }).catch(() => assert.fail(`the keyboard does not copy the text of ${name}`));
  });
  await goTo('the button of the header');
  await page.keyboard.press('Enter');
  await expectOpen(page, 'others', 'the Enter key on the button of the header');
  await goTo(`the line ${FIRST}`, 4);
  await page.keyboard.press('Enter');
  await expectOpen(page, FIRST, 'the Enter key on a line of the list');
  await goTo('the button that copies', 4);
  await copies('Enter', FIRST);
  const stops = new Set();
  for (let i = 0; i < 12; i++) {
    await next();
    const name = await at();
    assert.ok(['the card', 'the button that copies', 'nowhere'].includes(name), `the Tab key leaves the open card for ${name}`);
    stops.add(await page.evaluate(() => document.activeElement.className || document.activeElement.tagName));
  }
  assert.ok(['shut-card', 'ask-text', 'pill'].every((name) => stops.has(name)), `the Tab key reaches everything on a card, not only ${[...stops].join(', ')}`);
  await page.keyboard.press('Escape');
  await expectOpen(page, 'nothing', 'the Escape key on the card');
  await hasFocus(page, pillOf(page), 'the Escape key on the card');
  for (const scene of Object.keys(SCENE_ASKS)) await goTo(`the button of ${scene}`);
  await goTo(`the topic ${TOPICS[0]}`);
  await goTo(`the topic ${TOPICS.at(-1)}`, TOPICS.length);
  await page.keyboard.press('Space');
  await expectOpen(page, TOPICS.at(-1), 'the Space key on a topic');
  await goTo('the button that copies', 4);
  await copies('Space', TOPICS.at(-1));
  await page.keyboard.press('Escape');
  await expectOpen(page, 'nothing', 'the Escape key on the card of a topic');
  await hasFocus(page, topicOf(page, TOPICS.at(-1)), 'the Escape key on the card of a topic');
}

/** No word of a card or of the list is cut, and neither scrolls to the side. */
async function checkSheetsFit(page, what) {
  const fits = async (name) => {
    await expectOpen(page, name, `the card ${name} ${what}`);
    await rests(page);
    await checkCuts(page, `on the card ${name} ${what}`, `#card-${name} .paper`);
    assert.ok(await page.evaluate((q) => { const el = document.querySelector(q); return el.scrollWidth <= el.clientWidth; }, `#card-${name}`), `the card ${name} scrolls sideways ${what}`);
    await CLOSE['its button'](page);
    await expectOpen(page, 'nothing', `the card ${name} ${what}`);
  };
  await openFromList(page, 'route', what); // the longest one
  await fits('route');
  await othersOf(page).click();
  await fits('others');
}

/** The words on the cards, against what is behind them */
async function checkCardContrast(page) {
  for (const name of ['others', 'tools']) {
    if (name === 'others') await othersOf(page).click();
    else await openFromList(page, name, 'the card whose contrast is read');
    await expectOpen(page, name, 'the card whose contrast is read');
    await checkContrast(page, [[`#card-${name}`, 8]]);
    await CLOSE.Escape(page);
    await expectOpen(page, 'nothing', 'the card whose contrast is read');
  }
}

// ---- Browsers that can do less ----
/** Without scripts, the page has all of its parts, and its asks open their cards. */
async function checkNoScript(page, lang) {
  assert.equal(await page.locator(':is(.watch, .schemes, .scroll, .rounds, .handover, .more, .try):visible').count(), 0, 'without scripts, there is nothing to press that needs them');
  assert.deepEqual(await layers(page), FINISHED, 'without scripts, the first picture is finished');
  await page.emulateMedia({ reducedMotion: 'reduce' }); // The cards come and go at once.
  await pillOf(page).click();
  await page.waitForURL((url) => url.hash === '#agent');
  const list = page.locator('.ask-list button');
  assert.equal(await list.count(), IDS.length, 'without scripts, there is a list of the asks');
  await rests(page);
  assert.ok(await list.first().evaluate((el) => { const { top, bottom } = el.getBoundingClientRect(); return top >= 0 && bottom <= innerHeight; }), 'without scripts, the button of the header leads to the asks');
  await checkContrast(page, [['.hand', 72]]);
  for (const [i, name] of IDS.entries()) {
    const button = list.nth(i), card = page.locator(`#card-${name}`), text = card.locator('.ask-text');
    await button.click();
    assert.ok(await text.isVisible() && await text.evaluate((el) => getComputedStyle(el).userSelect !== 'none'), `without scripts, ${name} opens its card, and its text can be selected`);
    assert.equal(await text.textContent(), askText(lang, name), `without scripts, the text of ${name}`);
    assert.equal(await card.locator(':is(.pill, .link, [data-app]):visible').count(), 0, 'without scripts, nothing on a card needs them');
    await card.locator('.shut-card').click();
    await card.waitFor({ state: 'hidden', timeout: 2000 }).catch(() => assert.fail(`without scripts, the card of ${name} does not close`));
  }
  await checkPictures(page);
}
/** A window that is turned shows the same part, where the parts stand below each other, too. */
async function checkTurn(page, { width, height }) {
  const inMiddle = () => page.evaluate(() => [...document.querySelectorAll('.part')].findLast((part) => part.checkVisibility() && part.getBoundingClientRect().top <= innerHeight / 2)?.dataset.words);
  for (const name of [SCENES[0], SCENES.at(-1), 'hand']) {
    await page.evaluate((part) => new Promise((resolve) => {
      dispatchEvent(new Event('wheel')); // It is the reader who goes there.
      addEventListener('scroll', () => requestAnimationFrame(resolve), { once: true });
      document.querySelector(`.part[data-words="${part}"]`).scrollIntoView({ block: 'center', behavior: 'instant' });
    }), name);
    for (const [wide, high] of [[height, width], [width, height]]) {
      await turnTo(page, { width: wide, height: high });
      assert.equal(await inMiddle(), name, `a window that is turned to ${wide}x${high} shows another part`);
    }
  }
  // The same when the page has been loaded again in the middle, and the reader has not scrolled since
  await page.reload();
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(300);
  const before = await inMiddle();
  await turnTo(page, { width: height, height: width });
  assert.equal(await inMiddle(), before, 'after it has been loaded again, a window that is turned shows another part');
  await turnTo(page, { width, height });
  // Whoever scrolls right after the turn is not held.
  const isTold = page.evaluate(() => new Promise((resolve) => { addEventListener('resize', () => requestAnimationFrame(resolve), { once: true }); }));
  await page.setViewportSize({ width: height, height: width });
  await isTold;
  await page.evaluate(() => { dispatchEvent(new Event('wheel')); scrollTo({ top: 0, behavior: 'instant' }); });
  await page.waitForTimeout(300);
  assert.equal(await page.evaluate(() => scrollY), 0, 'after a turn, the reader cannot scroll');
}
/** The script of the page does not come. After some seconds the page is as without scripts. When it comes then, nothing is missing. */
async function checkLateScript(page, lang, url) {
  let give;
  const isGiven = new Promise((resolve) => { give = resolve; });
  await page.route(/\/_astro\/Home\.astro[^/]*\.js$/, async (address) => { await isGiven; await address.continue(); });
  await page.goto(url, { waitUntil: 'commit' });
  const list = page.locator('.ask-list button'), card = page.locator(`#card-${IDS[1]}`);
  await list.first().waitFor({ timeout: 15_000 }).catch(() => assert.fail('when the script of the page does not come, there is no list of the asks'));
  assert.equal(await list.count(), IDS.length, 'the list has all asks');
  assert.equal(await page.locator(':is(.watch, .schemes, .scroll, .rounds, .handover, .more, .try):visible').count(), 0, 'there is nothing to press that needs the script');
  assert.equal(await isFilm(page), false, 'without its script, the page has no film');
  await list.nth(1).click();
  await card.waitFor();
  assert.equal(await card.locator('.ask-text').textContent(), askText(lang, IDS[1]), 'the list opens the card');
  await card.locator('.shut-card').click();
  await card.waitFor({ state: 'hidden' });
  // A card that is open when the script comes stays open.
  await list.nth(1).click();
  await card.waitFor();
  give();
  await page.waitForFunction(() => window.ngxHome.isStarted && document.readyState === 'complete', null, { timeout: 15_000 });
  await page.waitForTimeout(300);
  assert.ok(await card.isVisible(), 'a script that comes late shuts the card that is open');
  await card.locator('.shut-card').click();
  await card.waitFor({ state: 'hidden' });
  await topicOf(page, 'docker').waitFor({ timeout: 15_000 }).catch(() => assert.fail('a script that comes late does not give the page its buttons'));
  assert.deepEqual([await list.first().isVisible(), await isFilm(page)], [false, false], 'a script that comes late leaves the parts where they are');
  await noteCopies(page);
  await topicOf(page, 'docker').click();
  await expectOpen(page, 'docker', 'a topic after a script that comes late');
  await page.locator('#card-docker .pill').click();
  await page.waitForFunction((text) => window.copied === text, askText(lang, 'docker'), { timeout: 3000 }).catch(() => assert.fail('a script that comes late does not copy an ask'));
  await CLOSE.Escape(page);
  await expectOpen(page, 'nothing', 'the card after a script that comes late');
  await checkPictures(page);
}
/** A browser without popovers: it knows neither their attributes, nor what a script does with them, nor :popover-open in a style. */
async function withoutPopovers(page) {
  await page.addInitScript(() => { for (const name of ['popover', 'showPopover', 'hidePopover', 'togglePopover']) delete HTMLElement.prototype[name]; });
  await page.route((url) => /(\/|\.css)$/.test(url.pathname), async (route) => {
    const answer = await route.fetch();
    await route.fulfill({ response: answer, body: (await answer.text()).replace(/ (popover(?:target(?:action)?)?=")/g, ' data-unknown-$1').replaceAll(':popover-open', ':unknown-popover') });
  });
}
async function checkNoPopovers(page, engine, lang) {
  assert.ok(await page.evaluate(() => !('popover' in HTMLElement.prototype) && !document.querySelector('[popover]')), 'the browser of this check has no popovers');
  assert.equal(await page.locator('.card:visible').count(), 0, 'without popovers, nothing is open at the start');
  await noteCopies(page);
  await checkButtons(page, engine, lang);
  await checkList(page, engine, lang);
}

/** What each of these browsers lacks, and that is why it gets the parts below each other. Nothing of the film is asked for. Only its program finds out about WebGL 2, and it comes with the list of the pictures. */
const LACKING = {
  'WebGL 2': () => { const { getContext } = HTMLCanvasElement.prototype; HTMLCanvasElement.prototype.getContext = function (kind, ...more) { return kind === 'webgl2' ? null : getContext.call(this, kind, ...more); }; },
  'a decoder': () => { delete window.VideoDecoder; },
  'room for much data': () => { Object.defineProperty(Navigator.prototype, 'connection', { configurable: true, get: () => ({ saveData: true }) }); },
};
/** The page of parts, whatever its reason: another paint works, every part has its pictures, and nothing of the film is loaded. */
async function checkParts(page, asked, hasProgram = false) {
  await checkPaints(page);
  await checkPictures(page);
  assert.deepEqual(asked.filter((url) => FILM.test(url) && !(hasProgram && PROGRAM.test(url))), [], 'the page of parts loads something of the film');
  assert.ok(asked.some((url) => /\/panel-/.test(url)), 'the page of parts has pictures of its own');
}

async function checkGuide(page, route, copy, scripts = true) {
  await page.goto(`${server.url}${route}guides/proxy-examples/`);
  const content = page.locator('.site-markdown-content');
  const blocks = content.locator('pre');
  const expected = ['route', 'usage', 'budget'].flatMap(id => [examples[id].nginx.code.trimEnd(), examples[id].ruby.code.trimEnd()]);
  assert.equal(await blocks.count(), 6, 'the guide retains all six snippets');
  for (const [i, code] of expected.entries()) await checkBlock(blocks.nth(i), code);
  const codeSections = await content.locator('h2, pre').evaluateAll(nodes => {
    const sections = [];
    for (const node of nodes) {
      if (node.tagName === 'H2') sections.push({id:node.id, blocks:0});
      else if (sections.length) sections.at(-1).blocks++;
    }
    return sections.filter(section => section.blocks);
  });
  assert.deepEqual(codeSections.map(section => section.blocks), [2, 2, 2], 'the guide has three request stages with an nginx/Ruby pair each');
  const headings = codeSections.map(section => section.id);
  const stageLinks = content.locator(':scope > ol').first().locator('a');
  assert.equal(await stageLinks.count(), 3);
  const toc = await page.locator('site-toc').isVisible() ? 'site-toc' : 'mobile-site-toc';
  for (const [i, id] of headings.entries()) {
    const stage = stageLinks.nth(i);
    assert.equal(decodeURIComponent((await stage.getAttribute('href')).slice(1)), id, 'the introduction targets the section heading itself');
    await stage.focus();
    await page.keyboard.press('Enter');
    await page.waitForURL(url => decodeURIComponent(url.hash.slice(1)) === id);
    assert.ok(await page.evaluate(id => {
      const heading = document.getElementById(id).getBoundingClientRect();
      const header = document.querySelector('header.header').getBoundingClientRect();
      return heading.top >= header.bottom - 1 && heading.bottom <= innerHeight;
    }, id), 'the introduction jump makes its heading visible below the header');
    if (scripts) await page.waitForFunction(({id, toc}) => {
      const current = document.querySelector(`${toc} a[aria-current="true"]`);
      return current && decodeURIComponent(current.hash.slice(1)) === id;
    }, {id, toc});
  }
  const positions = await blocks.evaluateAll(nodes => nodes.map(node => { const r=node.closest('.expressive-code').getBoundingClientRect(); return {left:r.left, top:r.top, bottom:r.bottom, width:r.width}; }));
  for (const [i, box] of positions.entries()) {
    assert.ok(box.width <= 681, 'guide code keeps the readable width');
    assert.ok(Math.abs(box.left - positions[0].left) <= 1, 'the guide snippets share one reading axis');
    if (i) assert.ok(box.top >= positions[i-1].bottom, 'the guide snippets follow in reading order');
  }
  await checkCopies(page, content, expected, copy);
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false, 'the guide has no overall horizontal scroll');
}

/** The ways out for whoever wants to read, in the header and at the foot */
async function followLinks(page, route) {
  const prefix = route === '/ja/' ? '/ja' : '', other = prefix ? '/' : '/ja/', isWide = page.viewportSize().width > PHONE.width;
  const destinations = [...(isWide ? [['.home-header', `${prefix}/docs/`]] : []), ['.home-header', other], ['.home-footer nav', `${prefix}/docs/`], ['.home-footer nav', `/v2${prefix}/`], ['.home-footer nav', `${prefix}/llms.txt`]];
  for (const [from, href] of destinations) {
    await page.goto(server.url + route);
    await page.locator(`${from} a[href="${href}"]`).click();
    await page.waitForURL(new URL(href, server.url).href);
    if (!href.endsWith('.txt')) assert.ok(await page.locator('main h1#_top').isVisible(), `${href} opens a page`);
  }
}

// Pictures of the first screen that do not come. Without the photograph the small
// blurred one of the HTML stays, and no mark of a broken picture is drawn.
async function checkMissing(page, missing, url) {
  await page.route(missing, (route) => route.abort());
  await page.goto(url);
  await page.waitForFunction(() => !('film' in document.documentElement.dataset) || document.documentElement.dataset.lights === 'done', null, { timeout: 15_000 });
  await page.waitForTimeout(300);
  const got = await page.evaluate(() => {
    const before = getComputedStyle(document.querySelector('.photo'), '::before'), images = [...document.querySelectorAll('.photo img')].filter((image) => image.checkVisibility({ visibilityProperty: true }));
    return {
      isBlurredThere: before.display !== 'none' && before.backgroundImage.startsWith('url("data:'),
      broken: images.filter((image) => image.complete && !image.naturalWidth).length,
      shown: images.map((image) => /\/(\w+)-/.exec(image.currentSrc)?.[1]).join(),
      extra: [...document.querySelectorAll('.photo > :is(i, .glow)')].filter((element) => element.checkVisibility()).length,
    };
  });
  const isThere = !missing.test('/see-');
  assert.deepEqual(got, { isBlurredThere: !(isThere && await isFilm(page)), broken: 0, shown: isThere ? 'see' : '', extra: 0 }, `without ${missing}`);
  checkFirst(await measure(page), false);
}

// The not-found page has no reading column: the development notice takes
// the content width and shares the edges of the 404 content (DESIGN.md,
// "Components and interactions").
async function checkNotFound(page) {
  const edges = await page.evaluate(() => {
    const banner = document.querySelector('[data-banner="v3"]');
    const hero = document.querySelector('.hero');
    const box = (e) => e && (({ left, right }) => ({ left, right }))(e.getBoundingClientRect());
    return { banner: box(banner), hero: box(hero) };
  });
  if (!edges.banner) return false;
  assert.ok(edges.hero, 'the not-found page shows its content');
  assert.ok(Math.abs(edges.banner.left - edges.hero.left) <= 1 && Math.abs(edges.banner.right - edges.hero.right) <= 1, `the notice of the not-found page shares the edges of its content (notice ${edges.banner.left}-${edges.banner.right}, content ${edges.hero.left}-${edges.hero.right})`);
  return true;
}

const failures = [];
const failed = async (label, page, error) => {
  failures.push(`${label}: ${error.message}`);
  const dir = path.join(site, 'build-screenshots/interaction');
  fs.mkdirSync(dir, { recursive: true });
  await page.screenshot({ path: path.join(dir, `${label.replace(/[^\w]+/g, '-')}.png`), scale: 'css' }).catch(() => {});
};
const counts = { film: 0, parts: 0, windows: 0, noScript: 0, notFound: 0 };
const errorsOf = (page) => { const errors = []; page.on('pageerror', (error) => errors.push(error.message)); return errors; };
const requestsOf = (page) => { const asked = []; page.on('request', (request) => asked.push(request.url())); return asked; };
// WebKit without a window can lose its graphics context while the machine has other work. Then the page shows its parts,
// as it should, and the film is looked at once more.
const LOST = /^The page shows its pictures: (null|the graphics processor has gone)\.$/;
const TOGETHER = 4; // pages of one browser at the same time
const lines = new Map(); // of the pages that wait for their turn, for each browser
let isLooked = false;    // `--only` has a word of at least one of them
/** One page of its own for `check`, which throws when something is wrong with it. `own` are the options of the browser, and `before` runs before the page is opened. */
function look(browser, label, own, check, before = () => {}) {
  if (!label.includes(options.only)) return undefined;
  isLooked = true;
  const line = lines.get(browser) ?? lines.set(browser, Array(TOGETHER).fill(Promise.resolve())).get(browser), turn = line.shift().then(() => attempt());
  line.push(turn);
  return turn;
  async function attempt(isAgain = false) {
    const context = await browser.newContext(own), page = await context.newPage(), reasons = [];
    page.hasNoScripts = own.javaScriptEnabled === false;
    page.on('console', (message) => { if (/^The page shows its pictures/.test(message.text())) reasons.push(message.text()); });
    try {
      await before(page);
      await check(page);
    } catch (error) {
      if (!isAgain && reasons.some((reason) => LOST.test(reason))) return attempt(true);
      await failed([label, ...reasons].join(', '), page, error);
    } finally {
      await context.close();
    }
  }
}
const open = async (page, url) => {
  await page.goto(url);
  await page.evaluate(() => document.fonts.ready);
};
/** Goes to a moment of the film, and waits until it rests there, or at the nearest place that was made for it (film/player.js). */
async function goToTime(page, time) {
  await isOpen(page);
  await page.evaluate((windows) => scrollTo({ top: Math.ceil(windows * document.querySelector('.stage').clientHeight), behavior: 'instant' }), scroll.inverse(time));
  const now = () => page.evaluate(() => Number(document.documentElement.dataset.time));
  for (let i = 0, before = NaN, quiet = 0; i < 120; i++) {
    const at = await now();
    quiet = at === before && Math.abs(at - time) < 0.45 ? quiet + 1 : 0;
    if (quiet === 2) return;
    before = at;
    await page.waitForTimeout(120);
  }
  assert.fail(`the film does not come to rest at ${time}, but at ${await now()}`);
}

async function checkRoute(browser, engine, route) {
  const jobs = [];
  const lang = langOf(route), url = server.url + route, [viewport] = patternsFor(engine.name()), phone = viewport.width === PHONE.width;
  const permissions = engine === chromium ? { permissions: ['clipboard-read', 'clipboard-write'] } : {};
  const at = (what) => `${engine.name()} ${route} ${viewport.width}px, ${what}`;
  const calm = { viewport, reducedMotion: 'reduce', ...permissions };

  jobs.push(look(browser, at('the film'), { viewport, ...permissions, ...(phone ? { isMobile: true, hasTouch: true } : {}) }, async (page) => {
    const errors = errorsOf(page), asked = requestsOf(page);
    await page.goto(url);
    await checkMotion(page, false);
    assert.ok(await areWhole(page, '.home h1'), 'a part of the title is not there');
    await page.evaluate(() => document.fonts.ready);
    await checkLayout(page, phone, true);
    await checkPointer(page);
    assert.deepEqual(asked.filter((address) => /\/panel-/.test(address)), [], 'the film loads the pictures of the page of parts');
    await checkPaints(page);
    await noteCopies(page);
    await checkCard(page, engine, { open: lineOf(page, FIRST), name: FIRST, lang, isListed: true, when: 'the list of the header' });
    // What a scene offers
    for (const [i, scene] of Object.keys(SCENE_ASKS).entries()) {
      await goToTime(page, OFFERS[scene][1] + 0.1);
      const open = page.locator(`.scene-${scene} .try`), name = SCENE_ASKS[scene];
      await checkCard(page, engine, { open, name, lang, close: CLOSES[i], when: `the button of ${scene}` });
    }
    await goToTime(page, END);
    await checkCard(page, engine, { open: topicOf(page, 'docker'), name: 'docker', lang, when: 'a topic at the end' });
    await page.waitForFunction(() => !('answers' in document.documentElement.dataset) && !document.getAnimations().length, null, { timeout: 10_000 });
    await checkPrint(page);
    assert.deepEqual(errors, [], 'no page exception');
    counts.film++;
  }, allowFilm));

  // The published page takes the pictures of the film from a host of their own (film/host.js).
  jobs.push(look(browser, at('the film from another host'), { viewport, ...(phone ? { isMobile: true, hasTouch: true } : {}) }, async (page) => {
    const errors = errorsOf(page), asked = requestsOf(page);
    await page.addInitScript((host) => { window.ngxMedia = host; }, media.url);
    await page.goto(url);
    await goToTime(page, OFFERS.route[1] + 0.1);
    await page.waitForFunction(() => window.ngxHome.film.shown !== 'near', null, { timeout: 15_000 }).catch(() => assert.fail('no picture comes from another host'));
    assert.deepEqual([...new Set(asked.filter((address) => /\.bin$/.test(address) && !/scheme|paint/.test(address)).map((address) => new URL(address).origin))], [media.url], 'where the pictures come from');
    assert.deepEqual(errors, [], 'no page exception');
  }, allowFilm));

  // A tablet that is turned. Safari on iPadOS tells the new size of the window before its shape, for which matchMedia() still
  // has the old answer then. Here every browser does so.
  if (!phone) jobs.push(look(browser, at('a tablet that is turned'), { viewport: { width: 1032, height: 1244 } }, async (page) => {
    await page.addInitScript(() => {
      const { matchMedia } = window;
      window.matchMedia = (query) => {
        const list = matchMedia.call(window, query);
        let known = list.matches;
        list.addEventListener('change', ({ matches }) => { known = matches; });
        return Object.defineProperty(list, 'matches', { get: () => known });
      };
    });
    await page.goto(url);
    await isOpen(page);
    await turnTo(page, { width: 1376, height: 900 });
    const { photo, stage, isLow } = await page.evaluate(() => {
      const [photo, stage] = ['.photo', '.stage'].map((name) => { const { left, top, right, bottom } = document.querySelector(name).getBoundingClientRect(); return [left, top, right, bottom].map(Math.round); });
      return { photo, stage, isLow: 'low' in document.documentElement.dataset };
    });
    assert.ok(!isLow && photo[0] <= 0 && photo[2] >= stage[2] && photo[3] >= stage[3], `the photograph has an edge in the window: ${photo} in ${stage}`);
    await page.waitForTimeout(600); // The place is held for a second (page.js).
    await goToTime(page, 42.8);
    assert.equal(await page.evaluate(() => window.ngxHome.film.film.form), 'pc', 'the pictures of the way');
  }, allowFilm));

  // The parts below each other. The page has one palette: the theme of the system changes nothing, which the light one shows here.
  jobs.push(look(browser, at('the parts below each other'), { ...calm, colorScheme: 'light' }, async (page) => {
    const errors = errorsOf(page), asked = requestsOf(page);
    await open(page, url);
    assert.equal(await page.evaluate(() => getComputedStyle(document.body).backgroundColor), PAGE_COLOR, 'the page keeps its own palette');
    await checkMotion(page, true);
    await checkLayout(page, phone);
    await checkParts(page, asked);
    await checkCuts(page, 'in the parts');
    for (const name of [...SCENES, 'hand']) await checkApart(page, name, 'in the parts');
    const bar = 72; // px, below the header
    await checkContrast(page, [['.home-header', 0], ['.see', bar], ...SCENES.map((name) => [`.scene-${name}`, bar]), ['.hand', bar], ['.home-footer', bar]]);
    await checkCardContrast(page);
    if (engine === chromium) await checkForcedColors(page);
    await checkPrint(page);
    assert.deepEqual(errors, [], 'no page exception');
    // WebKit reports the prefetches of Astro that a navigation ends as errors.
    await followLinks(page, route);
    await checkGuide(page, route, engine === chromium);
    counts.parts++;
  }));
  jobs.push(look(browser, at('the asks'), calm, async (page) => {
    const errors = errorsOf(page);
    await open(page, url);
    await noteCopies(page);
    await checkKeyboard(page, engine, lang);
    await open(page, url);
    await noteCopies(page);
    await checkButtons(page, engine, lang);
    await checkList(page, engine, lang);
    await checkChange(page, engine, lang);
    await checkRefused(page, lang);
    assert.deepEqual(errors, [], 'no page exception');
    await checkPageLink(page, lang);
  }));
  jobs.push(look(browser, at('the asks in a browser without popovers'), calm, async (page) => {
    await open(page, url);
    await checkNoPopovers(page, engine, lang);
  }, withoutPopovers));
  jobs.push(look(browser, at('the cards and the history'), calm, (page) => checkSteps(page, `${server.url}${route}docs/`, url)));

  // The words find their place in every window, in the film and in the parts below each other.
  for (const [width, height] of SHAPES) for (const reducedMotion of ['reduce', 'no-preference']) {
    const what = `at ${width}x${height}${reducedMotion === 'reduce' ? ' in the parts' : ''}`;
    jobs.push(look(browser, `${engine.name()} ${route} ${what}`, { viewport: { width, height }, reducedMotion }, async (page) => {
      await open(page, url);
      const isLow = height < 560;
      assert.equal(await isFilm(page), reducedMotion !== 'reduce' && !isLow, 'a window that is high enough has the film');
      checkFirst(await measure(page), isLow);
      await checkSideways(page, what);
      if (await isFilm(page)) {
        await checkCuts(page, what, '.home-header, .see');
        await checkFall(page);
        for (const [name, [, isThere, goes]] of Object.entries(WORDS).slice(1)) {
          // With its answer and its button, where it has them
          await goToTime(page, Math.min(END, goes, Math.max(isThere, ANSWERS[name]?.[1] ?? 0, OFFERS[name]?.[1] ?? 0) + 0.1));
          await checkCuts(page, what, `.home-header, [data-words="${name}"]`);
          await checkApart(page, name, what);
        }
      } else await checkCuts(page, what);
      if (reducedMotion === 'reduce') {
        // On a phone on its side, every part: there the words lie closest to the machine.
        await checkContrast(page, [['.see', 72], ...(isLow ? [...SCENES.map((name) => [`.scene-${name}`, 72]), ['.hand', 72]] : [])]);
        await checkSheetsFit(page, what);
      }
      if (!await isFilm(page)) for (const name of [...SCENES, 'hand']) await checkApart(page, name, what);
      counts.windows++;
    }, allowFilm));
  }
  // Twice the text in a narrow window, on this page and on one of the documentation
  if (phone) for (const width of [320, viewport.width]) for (const address of [route, `${route}guides/install/`]) {
    const what = `${address} at ${width}px with text at 200%`;
    jobs.push(look(browser, `${engine.name()} ${what}`, { viewport: { width, height: 874 }, reducedMotion: 'reduce' }, async (page) => {
      await open(page, server.url + address);
      await checkHeader(page, `${address} at ${width}px`, 3);
      await page.evaluate(() => { document.documentElement.style.fontSize = '200%'; });
      await checkHeader(page, what, 3);
      if (address !== route) return;
      await checkCuts(page, what);
      await checkSideways(page, what);
      await checkSheetsFit(page, what);
    }));
  }
  jobs.push(look(browser, at('without scripts'), { viewport, javaScriptEnabled: false }, async (page) => {
    await open(page, url);
    await checkLayout(page, phone);
    await checkNoScript(page, lang);
    await checkGuide(page, route, false, false);
    counts.noScript++;
  }));
  jobs.push(look(browser, at('a window that is turned'), calm, async (page) => { await open(page, url); await checkTurn(page, viewport); }));
  jobs.push(look(browser, at('a script that does not come'), { viewport }, (page) => checkLateScript(page, lang, url)));
  jobs.push(look(browser, at('without scripts and popovers'), { viewport, javaScriptEnabled: false }, async (page) => {
    await open(page, url);
    for (const name of IDS) assert.ok(await page.locator(`#card-${name} .ask-text`).isVisible(), `without scripts and popovers, the text of ${name} is not on the page`);
    await checkSideways(page, 'without scripts and popovers');
  }, withoutPopovers));
  await Promise.all(jobs);
}

/**
 * A phone's browser can give the window its size only after the photograph has been chosen (lights.js) and before the script
 * of the page listens, for example where another app opens the page: then the first screen is that of the window all the same.
 */
async function checkLateWindow(page, url) {
  const [early, late] = [{ width: 390, height: 844 }, { width: 390, height: 664 }], looks = () => page.evaluate(() => {
    const at = (element) => { const { left, top, width, height } = element.getBoundingClientRect(); return [left, top, width, height].map(Math.round); };
    return { isLow: 'low' in document.documentElement.dataset, picture: document.querySelector('.photo .lit img').currentSrc.split('/').at(-1), places: ['.photo', '.see h1', '.watch', '.schemes', '.scroll'].map((part) => at(document.querySelector(part))) };
  });
  let held, slow = null;
  await page.route(/\/page\.[^/]*\.js$/, async (route) => { await held; await route.continue(); });
  await page.route(/\/see-[^/]*$/, async (route) => { if (slow && route.request().url().includes(slow)) await new Promise((resolve) => { setTimeout(resolve, 400); }); await route.continue(); });
  /** The first screen of a visit with this paint, which the browser has kept from an earlier one */
  const visit = async (paint, first) => {
    let release;
    held = new Promise((resolve) => { release = resolve; });
    await page.setViewportSize(first);
    await page.goto(url, { waitUntil: 'commit' });
    await page.waitForFunction(() => document.querySelector('.photo .lit img')?.complete, null, { timeout: 10_000 });
    assert.equal((await looks()).isLow, first === late, 'the two windows of this look have the same photograph, so that it says nothing');
    await page.setViewportSize(late);
    await page.waitForTimeout(200);
    await page.evaluate((name) => { document.querySelector(`.schemes [value="${name}"]`).checked = true; }, paint);
    release();
    await isOpen(page);
    await page.waitForTimeout(700);
    assert.deepEqual(await page.evaluate(() => [...document.querySelectorAll('.photo .lit')].map((layer) => [layer.className, layer.querySelector('img').complete])), [['lit', true]], `${paint}: not one photograph is there`);
    return looks();
  };
  // With a paint that the browser has kept, two photographs are on their way: whichever comes first, the one for this window stays.
  for (const [paint, orders] of [['midnight', [null]], ['gunmetal', ['see-phone', 'see-short']]]) {
    const wanted = await visit(paint, late);
    for (slow of orders) assert.deepEqual(await visit(paint, early), wanted, `${paint}, ${slow ?? 'none'} late: the first screen is that of a window that is not there any more`);
    slow = null;
  }
}

/** What does not depend on the language */
async function checkEngine(browser, engine) {
  const jobs = [];
  const [viewport] = patternsFor(engine.name()), phone = viewport.width === PHONE.width, url = server.url + routes[0], at = (what) => `${engine.name()} ${routes[0]} ${viewport.width}px, ${what}`;
  for (const route of routes) jobs.push(look(browser, `${engine.name()} ${route} ${viewport.width}px, the first paint`, { viewport }, (page) => checkFirstPaint(page, server.url + route)));
  jobs.push(look(browser, `${engine.name()} ${routes[0]} 390px, a window that gets its size late`, {}, (page) => checkLateWindow(page, url), allowFilm));
  // Only Chromium says when the largest part is there, and only in a narrow window that part is the photograph.
  if (engine === chromium) jobs.push(look(browser, `chromium ${routes[0]} ${PHONE.width}px, the first paint`, { viewport: { width: PHONE.width, height: PHONE.height } }, (page) => checkFirstPaint(page, url)));
  for (const missing of [/\/(see|gem1)-/, /\/gem1-/]) for (const reducedMotion of ['reduce', 'no-preference']) {
    jobs.push(look(browser, at(`${reducedMotion}, pictures that do not come`), { viewport, reducedMotion }, (page) => checkMissing(page, missing, url), allowFilm));
  }
  for (const [what, takeAway] of Object.entries(LACKING)) jobs.push(look(browser, at(`a browser without ${what}`), { viewport }, async (page) => {
    const asked = requestsOf(page), errors = errorsOf(page), isLate = what === 'WebGL 2';
    await open(page, url);
    assert.equal(await isFilm(page), isLate, `without ${what}, the page knows ${isLate ? 'only when the film comes' : 'at once'} that it has no film`);
    // The film comes after the photograph, or with the first sign of the reader.
    await page.waitForFunction(() => !('film' in document.documentElement.dataset) && document.querySelector('.photo .lit img')?.complete && !document.getAnimations().length, null, { timeout: 15_000 });
    assert.deepEqual(await layers(page), FINISHED, `without ${what}, one sees the finished photograph`);
    await checkLayout(page, phone);
    await checkParts(page, asked, isLate);
    assert.deepEqual(errors, [], 'no page exception');
  }, (page) => page.addInitScript(takeAway)));
  jobs.push(look(browser, `${engine.name()} /404.html ${viewport.width}px`, { viewport }, async (page) => {
    await open(page, `${server.url}/404.html`);
    if (await checkNotFound(page)) counts.notFound++;
  }));
  await Promise.all(jobs);
}

try {
  await Promise.all(engines.map(async (engine) => {
    const browser = await engine.launch(engine === chromium ? { args: GRAPHICS } : {});
    try {
      await Promise.all([...routes.map((route) => checkRoute(browser, engine, route)), checkEngine(browser, engine)]);
    } finally {
      await browser.close();
    }
  }));
  // Text of twice the size through the setting of the browser, which the widths and heights of the styles follow
  const large = await chromium.launch({ args: [...GRAPHICS, '--blink-settings=defaultFontSize=32,defaultFixedFontSize=26'] });
  try {
    if (engines.includes(chromium)) for (const route of routes) for (const [width, height] of LARGE_TEXT) for (const reducedMotion of ['reduce', 'no-preference']) {
      const what = `with text of twice the size at ${width}x${height}`;
      await look(large, `${route} ${reducedMotion} ${what}`, { viewport: { width, height }, reducedMotion }, async (page) => {
        await open(page, server.url + route);
        checkFirst(await measure(page), true, true);
        await checkCuts(page, what, await isFilm(page) ? '.home-header, .see' : undefined);
        await checkSideways(page, what);
        if (await isFilm(page)) {
          await goToTime(page, END);
          await checkCuts(page, `at the end ${what}`, '.hand');
          await checkApart(page, 'hand', `at the end ${what}`);
        }
        if (reducedMotion === 'reduce') await checkSheetsFit(page, what);
      }, allowFilm);
    }
  } finally {
    await large.close();
  }
} finally {
  await server.close();
  await media.close();
}
if (!isLooked) failures.push(`no look has "${options.only}" in its name`);
if (failures.length) {
  for (const failure of failures) console.log(failure);
  console.log(`check-home-interaction: ${failures.length} failure(s); a picture of each is in build-screenshots/interaction/`);
  process.exit(1);
}
const names = engines.map((engine) => engine.name()).join('/');
console.log(`check-home-interaction: ok${options.only ? ` (only "${options.only}")` : ''}; ${names}, ${counts.film} pages with the film, ${counts.parts} with the parts below each other and ${counts.noScript} without scripts, and ${counts.windows} in the windows ${SHAPES.map((size) => size.join('x')).join(', ')}: nothing on the first screen lies over anything else, no word is cut, and no page scrolls sideways, also with text of twice the size; the first paint needs no file but the HTML; the light runs once within ${MOTION_END} ms and ends in the finished photograph; without it, the first screen keeps the small blurred one; without motion, scripts, WebGL 2, a decoder or room for much data, every part has its pictures, and nothing of the film is loaded; the ${IDS.length} asks, the own words of a reader and a changed text are copied to the letter with the mouse and with the keyboard, are selected where the clipboard is refused, and open in an app; a card is a step of the browser, and the focus and the place come back; all of it also without popovers; the words of the parts and of a card have a contrast of 4.5 with what is behind them; a printed page has the words only; six source snippets of the guide fit and copy exactly; the development notice shares the edges of the not-found content (${counts.notFound} pattern(s))`);

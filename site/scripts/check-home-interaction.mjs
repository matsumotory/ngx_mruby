// The home pages in the browsers (site/DESIGN.md, "The home page"): the
// place of the words and of the pictures, the lights after the load, what one
// can press, and the page whose parts stand below each other. Then the guide
// with the examples, and the not-found page. The film itself needs a graphics
// processor: check-home-film.mjs. Its first screen is checked here.
//
// The asks ("The asks of the home page"): the button of the header and the one
// in the ruby copy a text to the letter, the button says so, and nothing on the
// page moves. The card shows the same text, and hands over what a reader has
// changed in it. It is a step of the browser's history, and whatever closes it
// brings the reader back to the same place and the focus to what was pressed.
// All of it works with the keyboard alone, with a refused clipboard, in a
// browser without popovers, and without scripts the asks open their cards.
//
// The motion is checked against "The pictures of the home page": the lights
// after the load are painted layers and the words of the first screen, run
// once and end within five seconds in the finished photograph. Reduced motion,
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
import { allowFilm, areWhole, isFilm, turnTo } from './lib/home-film.mjs';
import { PHOTOGRAPHS } from './lib/home-photograph.mjs';
import { contrasts, linesOf } from './lib/text-contrast.mjs';
import { themeColors } from './lib/tokens.mjs';
import { claudeLink, codexLink } from './lib/page-actions.mjs';
import { examples } from './lib/proxy-examples.mjs';
import { SITE_URL } from './lib/site.mjs';
import { ASKS, askText, ownText } from '../src/home-page/asks.mjs';
import { END, WINDOWS, WORDS, askAt, scroll } from '../src/home-page/film/plan.js';
import { SCHEMES } from '../src/home-page/film/schemes.mjs';
import { HOME } from '../src/home-page/text.mjs';

const site = path.resolve(new URL('..', import.meta.url).pathname);
const options = { engine: '', only: '' };
for (let i = 2; i < process.argv.length; i += 2) {
  const name = process.argv[i].slice(2), value = process.argv[i + 1];
  assert.ok(value && name in options && (name !== 'engine' || ['chromium', 'webkit'].includes(value)), 'usage: check-home-interaction.mjs [--engine chromium|webkit] [--only WORD]');
  options[name] = value;
}
const engines = [chromium, webkit].filter((engine) => !options.engine || engine.name() === options.engine);
const server = await serve(path.join(site, 'dist'));
const routes = ['/', '/ja/'];
// site/DESIGN.md, "The home page": the longest page whose parts stand below each other
const HEIGHT = { pc: 7000, phone: 5400 };
// What the film loads: its program, its index and its pictures
const FILM = /\/_astro\/(film|files-(pc|phone)|(pc|phone)(-[\w-]+)?)\.[\w-]+\.(js|json|bin|avif)$/, PROGRAM = /\/_astro\/film\.[\w-]+\.js$/;
const MOTION_END = 5000;
// The greatest mean difference between a layer of the lights and the picture
// that it was cut from, of 255
const PATCH_LIGHT = 3;
const PAGE_COLOR = `rgb(${/(..)(..)(..)$/.exec(themeColors('home')['--color-bg-primary']).slice(1).map((x) => parseInt(x, 16)).join(', ')})`;
// The words are measured in these windows as well: a small phone, a phone
// without the bars of its browser and one on its side, a tablet in both ways, a
// small window of a computer, half of a large screen and all of it.
const SHAPES = [[320, 640], [402, 874], [844, 390], [768, 1024], [1024, 768], [1024, 1366], [800, 640], [960, 950], [1920, 1080]];

// Text of twice the size, in the layouts for a wide window and for a phone
const LARGE_TEXT = [[1440, 900], [402, 874], [390, 664], [1024, 1366]];

const SCENES = Object.keys(HOME.en.scenes), IDS = Object.keys(ASKS.en), FIRST = askAt(0);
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
    header: edges('.home-header'), footer: edges('.home-footer'), items: shown('.home-header > *').map(box),
    title: shown('.home h1 .phrase').map(line), buttons: shown('.watch').map(box), samples: shown('.schemes label').map(box),
    ruby: { x: photo.left + x * photo.width, y: photo.top + y * photo.height, radius: radius * photo.width },
    left: [...shown(':is(.home h1, .scene h2) .phrase').map((el) => [el.textContent, line(el).left]), ...shown('.home-header .site-title, .watch').map((el) => [el.className, box(el).left])],
    parts: [...document.querySelectorAll('.part')].map((part) => ({
      name: part.className, ...box(part),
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
 * The first screen: the header, the title, what one can press and the ruby,
 * none over another. A low window scrolls, and there a much larger text may
 * stand on the ruby, which is dark behind it.
 */
function checkFirst(got, isLow, isLargeText = false) {
  const { viewport, title, buttons, samples, items, ruby } = got;
  assert.deepEqual([title.length >= 2, samples.length, buttons.length], [true, got.hasScripts ? SCHEMES.length : 0, got.isFilm ? 1 : 0], 'the title, with scripts the samples of the paints, and for the film its button are there');
  const stone = { left: ruby.x - ruby.radius, right: ruby.x + ruby.radius, top: ruby.y - ruby.radius, bottom: ruby.y + ruby.radius };
  const parts = [['the ruby', stone], ...title.map((line) => ['the title', line]), ...buttons.map((button) => ['the button', button]), ...samples.map((box) => ['a sample of paint', box]), ...items.map((box) => ['the header', box])];
  for (const [i, [what, part]] of parts.entries()) {
    if (!i && isLargeText) continue;
    if (i) assert.ok(part.left >= 0 && part.right <= viewport.client + 0.5, `${what} is cut at the edge of the screen (${part.left.toFixed(0)} to ${part.right.toFixed(0)})`);
    for (const [other, box] of parts.slice(i + 1)) assert.ok(!overlaps(part, box), `${what} and ${other} lie over each other`);
    if (!isLow) assert.ok(part.bottom <= viewport.height, `${what} ends at ${part.bottom.toFixed(0)} px, below the first screen of ${viewport.height} px`);
  }
}

async function checkLayout(page, phone, shouldBeFilm = false) {
  const got = await measure(page), { viewport, header, footer, parts } = got;
  assert.equal(got.isFilm, shouldBeFilm, `the page ${shouldBeFilm ? 'is the film' : 'has its parts below each other'}`);
  checkFirst(got, false);
  await checkSideways(page, '');
  for (const edge of ['left', 'right']) assert.ok(Math.abs(footer[edge] - header[edge]) <= 1, `the footer and the header share the ${edge} edge`);
  assert.ok(got.left.length >= 8 + shouldBeFilm, 'the logo, the title and the headings are measured');
  for (const [name, left] of got.left) assert.ok(Math.abs(left - header.left) <= 1.5, `"${name}" starts at ${left.toFixed(1)}, not at the common left edge ${header.left}`);
  for (const [name, least] of got.controls) assert.ok(least >= 24, `"${name}": a target of ${least} px, under 24`);
  if (shouldBeFilm) return assert.equal(Math.round(got.height - (footer.bottom - footer.top)), Math.round((WINDOWS + 1) * viewport.height), `the film is as long as ${WINDOWS} windows, and stays in the window until then`);
  // Every part has its pictures, which cover it, and nothing is between two of them.
  for (const [i, { name, left, top, bottom, right, pictures }] of parts.entries()) {
    assert.equal(pictures.length, i === 0 || i === parts.length - 1 ? 1 : 2, `${name} has its pictures: before and after of a scene, and one of the first screen and of the end`);
    for (const picture of pictures) assert.ok(picture.left <= left + 0.5 && picture.right >= right - 0.5, `the picture of ${name} does not go from edge to edge`);
    // The photograph of the first screen goes over into the dark where the window is not high enough for it (home.css).
    if (i) assert.ok(pictures[0].top <= top + 0.5 && pictures.at(-1).bottom >= bottom - 0.5, `the pictures of ${name} do not cover it`);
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
/** At the end, what one says to an agent, the names below it and the round buttons do not lie over each other. */
async function checkEnd(page, what) {
  const over = await page.evaluate(() => {
    const shown = (q) => [...document.querySelectorAll(q)].filter((el) => el.checkVisibility({ visibilityProperty: true })).map((el) => { const { left, right, top, bottom } = el.getBoundingClientRect(); return { name: el.textContent.trim().slice(0, 20) || el.className || el.name, left, right, top, bottom }; });
    const boxes = shown('.says .now .phrase, .handover > .pill, .handover .ways > *, .names label, .rounds button'), found = [];
    boxes.forEach((a, i) => { for (const b of boxes.slice(i + 1)) if (a.left < b.right - 1 && a.right > b.left + 1 && a.top < b.bottom - 1 && a.bottom > b.top + 1) found.push(`${a.name} and ${b.name}`); });
    return found;
  });
  assert.deepEqual(over, [], `at the end, these lie over each other ${what}`);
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
  const isLight = !!target.closest('.photo[data-paint]') || target.matches('.see h1 .phrase, .see :is(.watch, .schemes)');
  return { isCalled: a instanceof CSSAnimation, clock: a.timeline instanceof DocumentTimeline, isLight, end: Number(endTime), iterations, target: `${target.tagName} ${target.className}` };
}));
const layers = (page) => page.evaluate(() => {
  const lit = document.querySelector('.photo .lit'), image = lit.querySelector('img'), style = getComputedStyle(lit);
  return {
    extra: [...document.querySelectorAll('.photo > :not(.lit, noscript), .photo .patch')].filter((element) => element.checkVisibility()).length,
    isWhole: style.visibility === 'visible' && style.maskImage === 'none' && style.opacity === '1' && image.complete && image.naturalWidth > 0,
    dim: [...document.querySelectorAll('.see .words :is(h1, .phrase, .watch, .schemes)')].filter((element) => getComputedStyle(element).opacity !== '1').length,
  };
});
const FINISHED = { extra: 0, isWhole: true, dim: 0 };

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
  assert.ok(moving.length >= 12, `the lights of the first screen go on after the load (${moving.length} animations)`);
  for (const a of moving) assert.ok(a.clock && a.isLight && a.iterations === 1 && a.end <= MOTION_END, `the lights are on the photograph and on the words of the first screen, run once and for ${MOTION_END} ms at most: ${JSON.stringify(a)}`);
  await page.waitForTimeout(MOTION_END);
  assert.deepEqual(await animations(page), [], `nothing moves on its own ${MOTION_END} ms after the load`);
  assert.deepEqual(await layers(page), FINISHED, 'the lights end in the finished photograph, with all of the words');
}

// Before their light, the ruby and the way of the red light are patches on the
// picture (lights.js). They must come from the same photograph: a patch that
// an older one left behind shows another stand until the light comes down.
// The patches are compared where no light falls.
async function checkPatches(page) {
  const [ruby, beam] = await page.evaluate(async () => {
    const photo = document.querySelector('.photo'), lit = photo.querySelector('.lit');
    const patches = [...window.ngxHome.picture('lights').querySelectorAll('.lit .patch')];
    photo.prepend(window.ngxHome.picture('dark'));
    lit.append(...patches);
    // A picture that is not decoded "sync" may be missing in the next screenshot of WebKit.
    await Promise.all([...photo.querySelectorAll('img')].map((image) => { image.decoding = 'sync'; return image.decode(); }));
    return patches.map((patch) => {
      const { x, y, width, bottom } = patch.getBoundingClientRect();
      return { x, y, width, height: Math.min(bottom, innerHeight) - y };
    });
  });
  await page.addStyleTag({ content: '.home-header, .see, .shade, [data-only="lit"] .patch, [data-only="dark"] .lit { visibility: hidden !important }' });
  const shot = async (clip, only) => {
    await page.evaluate((layer) => { document.documentElement.dataset.only = layer; }, only);
    // Without the finest edges, which depend on how far each picture is scaled down
    return sharp(await page.screenshot({ clip })).greyscale().blur(1.5).raw().toBuffer({ resolveWithObject: true });
  };
  for (const [what, clip, picture, isCompared] of [
    ['the ruby', ruby, 'dark', (x, y) => Math.hypot(x, y) < 0.4],
    ['the way of the red light', beam, 'lit', (x) => Math.abs(x) > 0.1 && Math.abs(x) < 0.34],
  ]) {
    const patch = await shot(clip, 'nothing'), under = await shot(clip, picture), { width, height } = patch.info;
    let sum = 0, count = 0;
    patch.data.forEach((gray, i) => {
      if (!isCompared((i % width) / width - 0.5, Math.floor(i / width) / height - 0.5)) return;
      sum += Math.abs(gray - under.data[i]);
      count++;
    });
    assert.ok(count > 500 && sum / count <= PATCH_LIGHT, `${what} before its light is not from the picture that it lies on: it differs by ${(sum / count).toFixed(1)} of 255, over ${PATCH_LIGHT}`);
  }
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
    const words = [...document.querySelectorAll('.home h1 .phrase, .scene h2 .phrase, .says .now .phrase, .home-versions a, .home-footer nav a')];
    return {
      painted: [...document.querySelectorAll('.home [data-paint], .home :is(button, input, [data-app]), .schemes, .names, .card, .ticket, .home-header .pill')].filter((el) => el.checkVisibility()).map((el) => el.className || el.tagName),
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
  assert.ok(got.height < 1500 && got.beyond === 0, `a printed page has no empty parts (${got.height} px), and no word beyond its edge`);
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
    return { paints: [...document.querySelectorAll('.schemes i')].filter((el) => getComputedStyle(el).backgroundImage.includes('samples')).length, without: ['.paper', '.ticket', '.home-header .pill', '.handover > .pill'].filter((q) => !edge(q)) };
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
    let left = (await page.evaluate(linesOf, { parts: part, withHidden: true })).map((_, i) => i);
    assert.ok(left.length >= 2, `${part} has ${left.length} lines of words`);
    while (left.length) {
      const { text, top } = (await page.evaluate(linesOf, { parts: part, withHidden: true }))[left[0]];
      await page.locator(part).first().evaluate((el, by) => { (el.closest('.card') ?? document.documentElement).scrollTop += by; }, Math.floor(top - edge));
      await rests(page);
      const lines = await page.evaluate(linesOf, { parts: part, withHidden: true });
      const read = left.filter((i) => lines[i].top >= edge - 1 && lines[i].top + lines[i].height <= height);
      assert.ok(read.length, `${part}: "${text}" cannot be read whole in the window`);
      // Without scripts, addStyleTag waits for good.
      const hidden = await page.evaluateHandle((content) => { const style = document.createElement('style'); style.textContent = content; document.head.append(style); return style; }, 'body :not([data-paint], [data-paint] *), ::placeholder { color: transparent !important; text-decoration-color: transparent !important; transition: none !important } .icon, .ring { visibility: hidden !important }');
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
const GOAL = 'One <b>gateway</b> & 3 keys', TICKET_STAYS = 7000; // milliseconds
const WAYS = ['click', 'Enter', 'Space'];
/** Until everything stands where the last press has put it: the page scrolls in the next frame. */
/** Two frames later. Without scripts, a page calls nothing back, so a short while has to do. */
const rests = (page) => Promise.race([page.evaluate(() => new Promise((resolve) => { requestAnimationFrame(() => requestAnimationFrame(resolve)); })), ...(page.hasNoScripts ? [page.waitForTimeout(150)] : [])]);
const pillOf = (page) => page.locator('.home-header .pill');
const choose = (page, name) => page.locator('.names label', { has: page.locator(`input[value="${name}"]`) }).click();
// Notes what the page gives to the clipboard, which only Chromium lets a program read, and to another app.
const noteCopies = (page) => page.evaluate(() => {
  const own = navigator.clipboard.writeText.bind(navigator.clipboard);
  navigator.clipboard.writeText = (text) => { window.copied = text; return own(text); };
  if (navigator.share) navigator.share = ({ text }) => { window.shared = text; return Promise.resolve(); };
});
const refuse = (page) => page.evaluate(() => { navigator.clipboard.writeText = () => Promise.reject(new Error('refused')); });
// The places of everything on the page, which a copy must not move. In the film, what is said goes into the ruby for a
// moment, and comes back to its place.
const places = (page) => page.evaluate(() => {
  const place = (el) => {
    if (el.matches('.says')) return [el.offsetLeft, el.offsetTop, el.offsetWidth, el.offsetHeight];
    const { left, top, width, height } = el.getBoundingClientRect();
    return [left, top, width, height].map((x) => x.toFixed(1));
  };
  const parts = document.querySelectorAll('.home-header, .home-header > *, .part, .words > *, .handover, .handover > *, .names label, .rounds button, .home-footer');
  return JSON.stringify([scrollY, document.documentElement.scrollHeight, ...[...parts].filter((el) => el.checkVisibility()).map((el) => [el.className || el.tagName, ...place(el)])]);
});

/** One press on a button that hands over an ask: its text is copied to the letter, the button says so, and nothing moves. */
async function checkHanded(page, engine, { button, way = 'click', text, lang, when }) {
  const { copied } = HOME[lang];
  await button.scrollIntoViewIfNeeded();
  await rests(page);
  const before = await places(page);
  await alone(async () => {
    await page.evaluate(() => { window.copied = null; });
    if (way === 'click') await button.click();
    else {
      await button.focus();
      await page.keyboard.press(way);
    }
    await page.waitForFunction(() => window.copied !== null, null, { timeout: 3000 }).catch(() => assert.fail(`${when}: nothing is copied`));
    assert.equal(await page.evaluate(() => window.copied), text, `${when}: the copied text`);
    if (engine === chromium) assert.equal(await page.evaluate(() => navigator.clipboard.readText()), text, `${when}: the text on the clipboard`);
  });
  await page.waitForFunction(([el, label]) => el.textContent.trim() === label && document.getElementById('ask-status').textContent === label, [await button.elementHandle(), copied], { timeout: 3000 }).catch(() => assert.fail(`${when}: the button and the status do not say that the text is copied`));
  assert.equal(await places(page), before, `${when}: a press moves something`);
}
/** The ways to go on with a text: the links to two apps on a computer, and the button that sends it to another app elsewhere */
async function checkWays(page, scope, text, when) {
  const ways = page.locator(scope), isComputer = await page.evaluate(() => matchMedia('(min-width: 641px) and (hover: hover)').matches);
  assert.deepEqual(await ways.locator('[data-app]').evaluateAll((links) => links.map((link) => link.href)), [claudeLink, codexLink].map((link) => link(text)), `${when}: the links to an app hand over the same text`);
  assert.equal(await ways.locator('[data-app]:visible').count(), isComputer ? 2 : 0, `${when}: the links to an app are there on a computer only`);
  const send = ways.locator('[data-share]:visible'), canSend = !isComputer && await page.evaluate(() => 'share' in navigator);
  assert.equal(await send.count(), canSend ? 1 : 0, `${when}: the button that sends the text is there where the browser can do it`);
  if (!canSend) return;
  await send.click();
  assert.equal(await page.evaluate(() => window.shared), text, `${when}: the text that is sent`);
}

/** What is open, as the page and the browser's history have it, what cannot be reached, and where the reader is */
const stateOf = (page) => page.evaluate((open) => ({
  open: [...document.querySelectorAll('.card')].find((card) => card.matches(open))?.id.slice(5) ?? 'nothing',
  step: history.state?.card?.slice(5) ?? 'nothing',
  ticket: document.querySelector('.ticket').matches(open),
  behind: ['.site-skip-link', '.home-header', 'main', '.home-footer'].map((part) => Boolean(document.querySelector(part).closest('[inert]'))),
  scroll: Math.round(scrollY),
}), OPEN);
/** Waits until this card is open, or nothing, in the page and in its step of the browser's history, and nothing behind it can be reached. */
async function expectOpen(page, what, when, scroll) {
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
  if (scroll !== undefined) assert.ok(Math.abs(state.scroll - scroll) <= 1, `${when}: the page goes from ${scroll} to ${state.scroll} px`);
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

/** A card shows the text that is copied, and closes to where the reader was. `open` is pressed, and `back` has the focus afterwards. */
async function checkCard(page, { open, back = open, name, text, close, when }) {
  const { scroll } = await stateOf(page), card = page.locator(`#card-${name}`);
  await open.click();
  await expectOpen(page, name, `${when}: its card`, scroll);
  assert.ok(!(await stateOf(page)).ticket, `${when}: the ticket is still there beside the card`);
  assert.ok(await card.evaluate((el) => el.contains(document.activeElement)), `${when}: the focus is on the card`);
  assert.equal(await card.locator('.ask-text').textContent(), text, `${when}: the text on the card`);
  await checkWays(page, `#card-${name} .card-actions`, text, `${when}, on its card`);
  await CLOSE[close](page);
  await expectOpen(page, 'nothing', `${when}: its card, then ${close}`, scroll);
  await hasFocus(page, back, `${when}: its card, then ${close}`);
}

/** The button of the header offers the ask of the moment, and a ticket comes out with the ways to go on. */
async function checkPill(page, engine, lang, name = FIRST) {
  const button = pillOf(page), text = askText(lang, name);
  assert.equal(await button.getAttribute('role'), 'button', 'with scripts, the link of the header is a button');
  for (const [i, way] of WAYS.entries()) {
    const when = `the button of the header with ${way}`;
    await checkHanded(page, engine, { button, way, text, lang, when });
    await page.waitForFunction((open) => document.querySelector('.ticket').matches(open) && !document.querySelector('.ticket').getAnimations().length, OPEN);
    const [ticket, above] = await page.evaluate(() => ['.ticket', '.home-header .pill'].map((q) => { const { left, right, top, bottom } = document.querySelector(q).getBoundingClientRect(); return { left, right, top, bottom }; }));
    assert.ok(ticket.top >= above.bottom && ticket.left >= 0 && ticket.right <= page.viewportSize().width, `${when}: the ticket stands below the button and inside the window`);
    await checkWays(page, '.ticket', text, `${when}, on the ticket`);
    if (i === 1) {
      await page.keyboard.press('Escape');
      await page.waitForFunction((open) => !document.querySelector('.ticket').matches(open), OPEN);
    } else await checkCard(page, { open: page.locator('.ticket [data-read]'), back: button, name, text, close: CLOSES[i], when });
  }
  await page.waitForFunction(([el, label]) => el.textContent.trim() === label, [await button.elementHandle(), HOME[lang].ask], { timeout: 5000 }).catch(() => assert.fail('the button of the header does not get its words back'));
}

/** Every ask in the ruby at the end: the reader sees what they say, and the button hands over the text of that ask. */
async function checkHandover(page, engine, lang) {
  const give = page.locator('.handover > .pill'), read = page.locator('.handover [data-read]');
  for (const [i, name] of IDS.entries()) {
    const text = askText(lang, name), when = `the ask ${name}`;
    await choose(page, name);
    const said = await page.evaluate(() => [...document.querySelectorAll('.says [data-say]')].filter((el) => getComputedStyle(el).visibility === 'visible').map((el) => [...el.querySelectorAll('.phrase')].map((line) => line.textContent).join('|')));
    assert.deepEqual(said, [ASKS[lang][name].say.join('|')], `${when}: what stands in the ruby`);
    await checkHanded(page, engine, { button: give, way: WAYS[i % 3], text, lang, when });
    await checkWays(page, '.handover .ways', text, when);
    if (i % 2 === 0) await checkCard(page, { open: read, name, text, close: CLOSES[(i / 2) % 4], when });
  }
}
/** The reader's own words become the goal of the text. */
async function checkOwn(page, engine, lang) {
  const give = page.locator('.handover > .pill'), read = page.locator('.handover [data-read]'), field = page.locator('.says input');
  await choose(page, 'words');
  assert.ok(await field.evaluate((el) => el === document.activeElement), 'whoever chooses the own words can write them at once');
  for (const [i, words] of [`  ${GOAL} `, `${GOAL} 2`, '   '].entries()) {
    const text = ownText(lang, words.trim()), when = `the own words "${words}"`;
    await field.fill(words);
    await checkHanded(page, engine, { button: give, way: WAYS[i], text, lang, when });
    await checkWays(page, '.handover .ways', text, when);
    await checkCard(page, { open: read, name: 'words', text, close: CLOSES[i], when });
  }
  await field.fill(GOAL);
  await alone(async () => {
    await field.press('Enter');
    await page.waitForFunction((text) => window.copied === text, ownText(lang, GOAL), { timeout: 3000 }).catch(() => assert.fail('the Enter key in the field does not hand over the own words'));
  });
}
/** A reader changes the text on a card: what is copied, sent and opened in an app is the changed one, also after the card has closed. */
async function checkChange(page, engine, lang) {
  const name = 'debug', card = page.locator(`#card-${name}`), field = card.locator('.ask-text'), changed = `${askText(lang, name)}\nand one more thing`;
  await choose(page, name);
  await page.locator('.handover [data-read]').click();
  await expectOpen(page, name, 'the card of a text to change');
  await field.evaluate((el) => {
    el.focus();
    getSelection().selectAllChildren(el);
    getSelection().collapseToEnd();
  });
  await page.keyboard.press('Enter');
  await page.keyboard.type('and one more thing');
  await checkHanded(page, engine, { button: card.locator('.pill'), text: changed, lang, when: 'a changed text' });
  await checkWays(page, `#card-${name} .card-actions`, changed, 'a changed text');
  await CLOSE.Escape(page);
  await expectOpen(page, 'nothing', 'the card of a changed text');
  await checkHanded(page, engine, { button: page.locator('.handover > .pill'), text: changed, lang, when: 'a changed text, from the ruby' });
  await checkWays(page, '.handover .ways', changed, 'a changed text, from the ruby');
}
/** The link to the page that an agent reads can be followed from a card, also where the text can be changed. */
async function checkPageLink(page, lang) {
  await page.route(`${SITE_URL}/**`, (route) => route.fulfill({ contentType: 'text/plain', body: 'a page of the documentation' }));
  await choose(page, 'route');
  await page.locator('.handover [data-read]').click();
  await expectOpen(page, 'route', 'the card with a link');
  const link = page.locator('#card-route .page a'), href = await link.getAttribute('href');
  assert.ok(askText(lang, 'route').includes(href));
  const { x, y } = await link.evaluate((el) => { const { left, top, width, height } = [...el.getClientRects()].at(-1); return { x: left + width / 2, y: top + height / 2 }; });
  await page.mouse.click(x, y);
  await page.waitForURL(href, { timeout: 3000 }).catch(() => assert.fail('a click on the link of a card does not open its page'));
}

/** A browser that refuses the clipboard: the card, with its text selected */
async function checkRefused(page, lang) {
  const { select } = HOME[lang], give = page.locator('.handover > .pill');
  await refuse(page);
  const isSelected = async (name, text, when) => {
    await expectOpen(page, name, when);
    await rests(page);
    // The lines may stand further apart than those of the text.
    const [selected, want] = [await page.evaluate(() => getSelection().toString()), text].map((words) => words.replace(/\s/g, ''));
    assert.equal(selected, want, `${when}: the text to copy by hand is selected`);
    assert.equal(await page.locator('#ask-status').textContent(), select, `${when}: the status for a screen reader`);
  };
  for (const [name, button] of [[FIRST, pillOf(page)], [IDS[1], give], ['words', give]]) {
    const text = name === 'words' ? ownText(lang, GOAL) : askText(lang, name), when = `a refused clipboard, ${name}`;
    if (button === give) await choose(page, name);
    if (name === 'words') await page.locator('.says input').fill(GOAL);
    await button.click();
    await isSelected(name, text, when);
    await page.evaluate(() => getSelection().removeAllRanges());
    await page.locator(`#card-${name} .pill`).click();
    await page.waitForFunction(() => getSelection().toString(), null, { timeout: 3000 }).catch(() => {});
    await isSelected(name, text, `${when}, on its card`);
    await page.keyboard.press('Escape');
    await expectOpen(page, 'nothing', when);
    await hasFocus(page, button, when);
  }
}

/** The ticket goes on its own, but not from under a hand that is about to press it. */
async function checkTicket(page, url) {
  await page.clock.install();
  await page.goto(url);
  await page.evaluate(() => { navigator.clipboard.writeText = () => Promise.resolve(); });
  const isThere = async () => (await stateOf(page)).ticket;
  const press = async () => {
    await pillOf(page).click();
    await page.waitForFunction((open) => document.querySelector('.ticket').matches(open), OPEN);
  };
  await press();
  await page.mouse.move(2, 200);
  await page.clock.fastForward(TICKET_STAYS - 500);
  assert.ok(await isThere(), `the ticket stays for ${TICKET_STAYS} ms`);
  await page.clock.fastForward(1000);
  assert.ok(!await isThere(), 'the ticket goes on its own');
  await press();
  await page.locator('.ticket [data-read]').hover();
  await page.clock.fastForward(TICKET_STAYS + 500);
  assert.ok(await isThere(), 'the ticket stays under a pointer');
  await page.mouse.move(2, 200);
  await page.clock.fastForward(TICKET_STAYS + 500);
  assert.ok(!await isThere(), 'the ticket goes when the pointer has left it');
}

/**
 * A card is a step of its own in the browser's history: it is open at that
 * step and closed at every other one, however the reader comes there. What
 * closes leaves the page where it was, also after the reader has read on.
 */
async function checkSteps(page, start, url) {
  const goDown = async (top) => { await page.evaluate((y) => scrollTo({ top: y, behavior: 'instant' }), top); await rests(page); };
  // The clipboard is refused, so the card comes at once.
  const open = async () => { await refuse(page); await pillOf(page).click(); };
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

/** From the first screen to a copied text, its card and back, with the keyboard alone */
async function checkKeyboard(page, engine, lang) {
  // WebKit goes to links with this key only.
  const next = () => page.keyboard.press(engine === webkit ? 'Alt+Tab' : 'Tab', { delay: 60 });
  const at = () => page.evaluate(() => {
    const el = document.activeElement;
    return el === document.body ? 'nowhere' : el.matches('.home-header .pill') ? 'the button of the header' : el.matches('.handover > .pill') ? 'the button in the ruby' : el.closest('.ticket') ? 'the ticket'
      : el.matches('.handover [data-read]') ? 'the button that opens the card' : el.closest('.names') ? 'the names' : el.closest('.card') ? 'the card' : el.className || el.tagName;
  });
  const goTo = async (name, most = 25) => {
    for (let i = 0; i < most; i++) {
      await next();
      if (await at() === name) return;
    }
    assert.fail(`the Tab key does not reach ${name}${most < 25 ? ' next' : ''}, but ${await at()}`);
  };
  const copies = (key, name) => alone(async () => {
    await page.keyboard.press(key);
    await page.waitForFunction((text) => window.copied === text, askText(lang, name), { timeout: 3000 }).catch(() => assert.fail(`the keyboard does not copy the text of ${name}`));
  });
  await goTo('the button of the header');
  await copies('Enter', FIRST);
  // The ticket goes after some seconds, so it is the next thing after the button that has brought it.
  await page.waitForFunction((open) => document.querySelector('.ticket').matches(open), OPEN);
  await goTo('the ticket', 1);
  await page.keyboard.press('Escape');
  await hasFocus(page, pillOf(page), 'the Escape key on the ticket');
  await goTo('the button in the ruby');
  await goTo('the names');
  await page.keyboard.press('ArrowRight');
  await page.keyboard.press('ArrowRight');
  const chosen = () => page.evaluate(() => document.querySelector('.names :checked').value);
  assert.equal(await chosen(), IDS[2], 'the arrow keys choose among the names');
  // To the last name, the one for the reader's own words, which have a field, and back
  for (const [key, last] of [['ArrowRight', 'words'], ['ArrowLeft', IDS[2]]]) {
    for (let i = 2; i < IDS.length; i++) {
      await page.keyboard.press(key);
      assert.equal(await at(), 'the names', `an arrow key leaves the names at ${await chosen()}`);
    }
    assert.equal(await chosen(), last, 'the arrow keys go through all the names');
  }
  await page.locator('.handover > .pill').focus();
  await copies('Space', IDS[2]);
  await goTo('the button that opens the card');
  await page.keyboard.press('Enter');
  await expectOpen(page, IDS[2], 'the Enter key on the button that opens the card');
  const stops = new Set();
  for (let i = 0; i < 12; i++) {
    await next();
    const name = await at();
    assert.ok(['the card', 'nowhere'].includes(name), `the Tab key leaves the open card for ${name}`);
    stops.add(await page.evaluate(() => document.activeElement.className || document.activeElement.tagName));
  }
  assert.ok(['shut-card', 'ask-text', 'pill'].every((name) => stops.has(name)), `the Tab key reaches everything on a card, not only ${[...stops].join(', ')}`);
  await page.keyboard.press('Escape');
  await expectOpen(page, 'nothing', 'the Escape key on the card');
  await hasFocus(page, page.locator('.handover [data-read]'), 'the Escape key on the card');
}

/** No word of a card or of the ticket is cut, and neither scrolls to the side. */
async function checkSheetsFit(page, what) {
  const fits = async (sheet, scroller, parts) => {
    await rests(page);
    await checkCuts(page, `on ${sheet} ${what}`, parts);
    assert.ok(await page.evaluate((q) => { const el = document.querySelector(q); return el.scrollWidth <= el.clientWidth; }, scroller), `${sheet} scrolls sideways ${what}`);
  };
  await page.evaluate(() => { navigator.clipboard.writeText = () => Promise.resolve(); });
  await pillOf(page).click();
  await page.waitForFunction((open) => document.querySelector('.ticket').matches(open), OPEN);
  await fits('the ticket', '.ticket', '.ticket');
  await page.locator('.ticket [data-read]').click();
  await expectOpen(page, FIRST, `the card ${what}`);
  await fits('the card', `#card-${FIRST}`, `#card-${FIRST} .paper`);
  await CLOSE['its button'](page);
  await expectOpen(page, 'nothing', `the card ${what}`);
}

/** The words on a card, against what is behind them */
async function checkCardContrast(page, name) {
  await page.evaluate((id) => {
    document.querySelector(`.names input[value="${id}"]`).click();
    document.querySelector('.handover [data-read]').click();
  }, name);
  await expectOpen(page, name, 'the card whose contrast is read');
  await checkContrast(page, [[`#card-${name}`, 8]]);
  await CLOSE.Escape(page);
  await expectOpen(page, 'nothing', 'the card whose contrast is read');
}

// ---- Browsers that can do less ----
/** Without scripts, the page has all of its parts, and its asks open their cards. */
async function checkNoScript(page, lang) {
  assert.equal(await page.locator(':is(.watch, .schemes, .rounds, .handover, .names):visible').count(), 0, 'without scripts, there is nothing to press that needs them');
  assert.deepEqual(await layers(page), FINISHED, 'without scripts, the first picture is finished');
  await page.emulateMedia({ reducedMotion: 'reduce' }); // The cards come and go at once.
  await pillOf(page).click();
  await page.waitForURL((url) => url.hash === '#agent');
  const list = page.locator('.ask-list button');
  assert.equal(await list.count(), IDS.length, 'without scripts, there is a list of the asks');
  await checkContrast(page, [['.hand', 72]]);
  for (const [i, name] of IDS.entries()) {
    const button = list.nth(i), card = page.locator(`#card-${name}`), text = card.locator('.ask-text');
    if (!i) assert.ok(await button.evaluate((el) => { const { top, bottom } = el.getBoundingClientRect(); return top >= 0 && bottom <= innerHeight; }), 'without scripts, the button of the header leads to the asks');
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
  const inMiddle = () => page.evaluate(() => [...document.querySelectorAll('.part')].findLast((part) => part.getBoundingClientRect().top <= innerHeight / 2)?.dataset.words);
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
  assert.equal(await page.locator(':is(.watch, .schemes, .rounds, .handover, .names):visible').count(), 0, 'there is nothing to press that needs the script');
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
  await page.locator('.handover > .pill').waitFor({ timeout: 15_000 }).catch(() => assert.fail('a script that comes late does not give the page its buttons'));
  assert.deepEqual([await list.first().isVisible(), await isFilm(page)], [false, false], 'a script that comes late leaves the parts where they are');
  await noteCopies(page);
  await choose(page, IDS[2]);
  await page.locator('.handover > .pill').click();
  await page.waitForFunction((text) => window.copied === text, askText(lang, IDS[2]), { timeout: 3000 }).catch(() => assert.fail('a script that comes late does not copy an ask'));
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
  assert.equal(await page.locator(':is(.card, .ticket):visible').count(), 0, 'without popovers, nothing is open at the start');
  await noteCopies(page);
  await checkPill(page, engine, lang);
  const read = page.locator('.handover [data-read]');
  for (const [i, close] of CLOSES.entries()) {
    const name = IDS[i + 1];
    await choose(page, name);
    await checkCard(page, { open: read, name, text: askText(lang, name), close, when: `without popovers, the ask ${name}` });
  }
}

/** What each of these browsers lacks, and that is why it gets the parts below each other. Nothing of the film is asked for, but for its program, which finds out about WebGL 2. */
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

// Photographs of the first screen that do not come. The small blurred one of the
// HTML stays, or the dark one, and no mark of a broken picture is drawn.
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
      extra: [...document.querySelectorAll('.photo > i, .photo .patch')].filter((element) => element.checkVisibility()).length,
    };
  });
  const isAll = missing.test('/dark-');
  assert.deepEqual(got, { isBlurredThere: true, broken: 0, shown: await isFilm(page) && !isAll ? 'dark' : '', extra: 0 }, `without ${missing}`);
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
/** One page of its own for `check`, which throws when something is wrong with it. `own` are the options of the browser, and `before` runs before the page is opened. */
function look(browser, label, own, check, before = () => {}) {
  if (!label.includes(options.only)) return undefined;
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
const goToEnd = async (page) => {
  await page.evaluate((windows) => scrollTo({ top: Math.ceil(windows * document.querySelector('.stage').clientHeight), behavior: 'instant' }), WINDOWS);
  await page.waitForFunction(() => document.documentElement.dataset.time === '120.00', null, { timeout: 30_000 }).catch(() => assert.fail('the film does not come to its end'));
};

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
    assert.ok(await areWhole(page, '.home h1'), 'the light leaves a part of the title in the dark');
    await page.evaluate(() => document.fonts.ready);
    await checkLayout(page, phone, true);
    assert.deepEqual(asked.filter((address) => /\/panel-/.test(address)), [], 'the film loads the pictures of the page of parts');
    await checkPaints(page);
    await noteCopies(page);
    await checkHanded(page, engine, { button: pillOf(page), text: askText(lang, FIRST), lang, when: 'the button of the header' });
    await checkWays(page, '.ticket', askText(lang, FIRST), 'the ticket');
    await CLOSE.Escape(page);
    await goToEnd(page);
    await checkEnd(page, 'in the film');
    await checkCuts(page, 'at the end of the film', '.home-header, .hand');
    await choose(page, IDS[1]);
    await checkHanded(page, engine, { button: page.locator('.handover > .pill'), text: askText(lang, IDS[1]), lang, when: 'the button in the ruby' });
    await page.waitForFunction(() => !('answers' in document.documentElement.dataset) && !document.getAnimations().length, null, { timeout: 10_000 });
    await checkPrint(page);
    assert.deepEqual(errors, [], 'no page exception');
    counts.film++;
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
    await checkEnd(page, 'in the parts');
    const bar = 72; // px, below the header
    await checkContrast(page, [['.home-header', 0], ['.see', bar], ...SCENES.map((name) => [`.scene-${name}`, bar]), ['.hand', bar], ['.home-footer', bar]]);
    await checkCardContrast(page, 'tools');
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
    await checkPill(page, engine, lang);
    await checkHandover(page, engine, lang);
    await checkOwn(page, engine, lang);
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
        for (const [name, [, isThere]] of Object.entries(WORDS).slice(1)) {
          await page.evaluate((top) => scrollTo({ top, behavior: 'instant' }), scroll.inverse(Math.min(END, isThere)) * height);
          await page.waitForFunction((time) => Number(document.documentElement.dataset.time) > time - 0.5, Math.min(END, isThere), { timeout: 30_000 });
          await checkCuts(page, what, `.home-header, .${name === 'hand' ? name : `scene-${name}`}`);
        }
      } else await checkCuts(page, what);
      if (reducedMotion === 'reduce') {
        await checkContrast(page, [['.see', 72]]);
        await checkSheetsFit(page, what);
      }
      await checkEnd(page, what);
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

/** What does not depend on the language */
async function checkEngine(browser, engine) {
  const jobs = [];
  const [viewport] = patternsFor(engine.name()), phone = viewport.width === PHONE.width, url = server.url + routes[0], at = (what) => `${engine.name()} ${routes[0]} ${viewport.width}px, ${what}`;
  jobs.push(look(browser, at('the layers of the lights'), { viewport, reducedMotion: 'reduce' }, async (page) => {
    await open(page, url);
    await checkPatches(page);
  }));
  for (const missing of [/\/(dark|see|gem\d|beam0)-/, /\/see-/]) for (const reducedMotion of ['reduce', 'no-preference']) {
    jobs.push(look(browser, at(`${reducedMotion}, photographs that do not come`), { viewport, reducedMotion }, (page) => checkMissing(page, missing, url), allowFilm));
  }
  for (const [what, takeAway] of Object.entries(LACKING)) jobs.push(look(browser, at(`a browser without ${what}`), { viewport }, async (page) => {
    const asked = requestsOf(page), errors = errorsOf(page), isLate = what === 'WebGL 2';
    await open(page, url);
    assert.equal(await isFilm(page), isLate, `without ${what}, the page knows ${isLate ? 'only when the film comes' : 'at once'} that it has no film`);
    // The film comes some seconds after the lights, or with the first sign of the reader.
    await page.waitForFunction(() => !('film' in document.documentElement.dataset) && document.querySelector('.photo .lit img')?.complete && !document.getAnimations().length, null, { timeout: 15_000 });
    assert.deepEqual(await layers(page), FINISHED, `without ${what}, the finished photograph takes the place of the lights`);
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
    const browser = await engine.launch();
    try {
      await Promise.all([...routes.map((route) => checkRoute(browser, engine, route)), checkEngine(browser, engine)]);
    } finally {
      await browser.close();
    }
  }));
  // Text of twice the size through the setting of the browser, which the widths and heights of the styles follow
  const large = await chromium.launch({ args: ['--blink-settings=defaultFontSize=32,defaultFixedFontSize=26'] });
  try {
    if (engines.includes(chromium)) for (const route of routes) for (const [width, height] of LARGE_TEXT) for (const reducedMotion of ['reduce', 'no-preference']) {
      const what = `with text of twice the size at ${width}x${height}`;
      await look(large, `${route} ${reducedMotion} ${what}`, { viewport: { width, height }, reducedMotion }, async (page) => {
        await open(page, server.url + route);
        checkFirst(await measure(page), true, true);
        await checkCuts(page, what, await isFilm(page) ? '.home-header, .see' : undefined);
        await checkSideways(page, what);
        if (reducedMotion === 'reduce') await checkSheetsFit(page, what);
      }, allowFilm);
    }
  } finally {
    await large.close();
  }
} finally {
  await server.close();
}
if (failures.length) {
  for (const failure of failures) console.log(failure);
  console.log(`check-home-interaction: ${failures.length} failure(s); a picture of each is in build-screenshots/interaction/`);
  process.exit(1);
}
const names = engines.map((engine) => engine.name()).join('/');
console.log(`check-home-interaction: ok${options.only ? ` (only "${options.only}")` : ''}; ${names}, ${counts.film} pages with the film, ${counts.parts} with the parts below each other and ${counts.noScript} without scripts, and ${counts.windows} in the windows ${SHAPES.map((size) => size.join('x')).join(', ')}: nothing on the first screen lies over anything else, no word is cut, and no page scrolls sideways, also with text of twice the size; the lights run once within ${MOTION_END} ms and end in the finished photograph with the whole title; without its photographs, the first screen keeps the small blurred one or the dark one; without motion, scripts, WebGL 2, a decoder or room for much data, every part has its pictures, and nothing of the film is loaded; the ${IDS.length} asks, the own words of a reader and a changed text are copied to the letter with the mouse and with the keyboard, are selected where the clipboard is refused, and open in an app; a card is a step of the browser, and the focus and the place come back; all of it also without popovers; the words of the parts and of a card have a contrast of 4.5 with what is behind them; a printed page has the words only; six source snippets of the guide fit and copy exactly; the development notice shares the edges of the not-found content (${counts.notFound} pattern(s))`);

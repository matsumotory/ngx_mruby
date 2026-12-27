// The home pages in the browsers (site/DESIGN.md, "The home page"): the
// place of the words and of the pictures, the lights after the load, the page
// of pictures, and the asks. Then the guide with the examples, and the
// not-found page. The way down through the moving page needs a graphics
// processor: check-home-3d.mjs. Its first screen is checked here, with a
// browser that says that it has one.
//
// The asks ("The asks of the home page"): whatever is pressed for one opens
// the menu at it, and closing the menu brings the reader back to the same
// place and the focus to what was pressed. One row is open at a time, and the
// pressed row stays where it is. Every button copies exactly the text of its
// row, and so do the links to an app. The field makes a text of the reader's
// own words. All of it works with the keyboard alone, and without scripts the
// rows and their texts are there.
//
// The motion is checked against "The pictures of the home page": what a
// clock moves is in a painted layer of the first act, runs once and ends
// within five seconds in the finished photograph. Reduced motion, print, a
// page without JavaScript and a browser without WebGL 2 or without a graphics
// processor show the finished pictures and load nothing of the moving part.
//
//   node scripts/check-home-interaction.mjs [--engine chromium|webkit]
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { chromium, webkit } from 'playwright';
import sharp from 'sharp';
import { serve } from './lib/serve.mjs';
import { PHONE, patternsFor } from './lib/patterns.mjs';
import { contrasts, linesOf } from './lib/text-contrast.mjs';
import { themeColors } from './lib/tokens.mjs';
import { claudeLink, codexLink } from './lib/page-actions.mjs';
import { examples } from './lib/proxy-examples.mjs';
import { ASKS, OWN, askText } from '../src/home-page/asks.mjs';
import { HOME } from '../src/home-page/text.mjs';

const site = path.resolve(new URL('..', import.meta.url).pathname);
const [option, only] = process.argv.slice(2);
assert.ok(!option || (option === '--engine' && ['chromium', 'webkit'].includes(only)), 'usage: check-home-interaction.mjs [--engine chromium|webkit]');
const engines = [chromium, webkit].filter((engine) => !only || engine.name() === only);
const server = await serve(path.join(site, 'dist'));
const routes = ['/', '/ja/'];
// site/DESIGN.md, "The home page": the longest page, the moving one and the one of pictures
const HEIGHT = { moving: { pc: 5350, phone: 4600 }, pictures: { pc: 4350, phone: 4500 } };
// What is loaded when the reader goes down
const MOVING = /\/_astro\/(descent|engine-canvas|inside-canvas|studio)\./;
/** The browser says that it has a graphics processor. Nothing is drawn before the page scrolls. */
const pretend = (page) => page.addInitScript(() => {
  const { getContext } = HTMLCanvasElement.prototype, { getParameter } = WebGL2RenderingContext.prototype;
  HTMLCanvasElement.prototype.getContext = function (kind, attributes) {
    return getContext.call(this, kind, attributes && { ...attributes, failIfMajorPerformanceCaveat: false });
  };
  WebGL2RenderingContext.prototype.getParameter = function (name) {
    const value = getParameter.call(this, name);
    return typeof value === 'string' && /swiftshader|llvmpipe|software/i.test(value) ? 'a graphics processor' : value;
  };
});
const MOTION_END = 5000;
// The greatest mean difference between a layer of the lights and the picture
// that it was cut from, of 255
const PATCH_LIGHT = 3;
const PAGE_COLOR = `rgb(${/(..)(..)(..)$/.exec(themeColors('home')['--color-bg-primary']).slice(1).map((x) => parseInt(x, 16)).join(', ')})`;
// The words are measured in these windows as well: a small phone, two phones
// with the bars of their browser, a phone on its side, a tablet in both ways
// and a large screen.
const WINDOWS = [[320, 640], [390, 664], [402, 664], [844, 390], [768, 1024], [1024, 1366], [1920, 1080]];
const LARGE_TEXT = [[1440, 900], [402, 874], [390, 664], [1024, 1366]];

const SCENES = Object.keys(HOME.en.scenes);
const langOf = (route) => (route === '/ja/' ? 'ja' : 'en');
const COVER_CLOSES = 360; // the menu, in milliseconds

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
    await button.click();
    await page.waitForFunction(async (source) => (await navigator.clipboard.readText()) === source, code);
  }
}

async function measure(page) {
  return page.evaluate((scenes) => {
    const box = (el) => { const { left, right, top, bottom, width, height } = el.getBoundingClientRect(); return { left, right, top: top + scrollY, bottom: bottom + scrollY, width, height }; };
    const shown = (q) => [...document.querySelectorAll(q)].filter((el) => el.checkVisibility() && el.getClientRects().length);
    const one = (q) => box(shown(q)[0]);
    // A line of the title is as wide as its letters, and its box as the longest line.
    const line = (el) => {
      const range = document.createRange();
      range.selectNodeContents(el);
      const { left, right, width } = box(range);
      return { ...box(el), left, right, width };
    };
    // What can be pressed may be higher than the word (::after).
    const target = (el) => {
      const after = getComputedStyle(el, '::after');
      return Math.max(box(el).height, after.position === 'absolute' ? parseFloat(after.height) || 0 : 0);
    };
    // The space that a face leaves before the first letter of a line is taken back (home.css).
    const start = (el) => el.getBoundingClientRect().left - (el.matches('.phrase') ? parseFloat(getComputedStyle(el).marginLeft) : 0);
    // Where the ruby is in the first picture, as a share of it (descent/path.js)
    const photo = one('.photo'), isLow = 'low' in document.documentElement.dataset, wide = photo.width > photo.height;
    const [x, y, radius] = isLow ? [0.6402, 0.456, 0.0438] : wide ? [0.6324, 0.456, 0.0274] : [0.6547, 0.3678, 0.0811];
    const ruby = { x: photo.left + x * photo.width, y: photo.top + y * photo.height, radius: radius * photo.width };
    return {
      viewport: { width: innerWidth, height: innerHeight, client: document.documentElement.clientWidth },
      isMoving: 'moving' in document.documentElement.dataset,
      scroll: document.documentElement.scrollWidth,
      height: document.documentElement.scrollHeight,
      header: one('.site-header'), footer: one('.data-plate'),
      positions: ['header.header', 'button.site-menu-button'].map((q) => getComputedStyle(document.querySelector(q)).position),
      title: shown('.home h1 .phrase').map(line), buttons: shown('.home-actions > .tube, .chips a, .halt').map(box), versions: one('.home-versions'), schemes: shown('.schemes').map(box), samples: shown('.schemes > *').map(box), ruby,
      left: ['.home h1 .phrase', '.home-actions > *', '.home-versions', '.scene h2 .phrase:first-child', '.ruby', '.scene .tube'].flatMap((q) => shown(q).map((el) => [q, start(el)])),
      plate: one('.home .ask-plate'),
      acts: [['.see', '.frame', '.photo .lit img'], ...scenes.map((name) => [`.scene-${name}`, `.scene-${name} .scene-still`, `.scene-${name} .scene-still img`]), ['.hand', '.cover', '.cover img']]
        .map(([act, picture, images]) => ({ name: act, act: one(act), picture: shown(picture).map(box)[0], loaded: shown(images).length > 0 && shown(images).every((image) => image.complete && image.naturalWidth > 0) })),
      controls: shown('.home :is(a, button, label, summary, input:not(label input)), .data-plate a, .site-menu-button').map((el) => [el.textContent.trim() || el.getAttribute('aria-label'), target(el)]),
      headings: scenes.map((name) => shown(`.scene-${name} h2`).map(box)[0]),
    };
  }, SCENES);
}

// Two boxes that meet may share a pixel through rounding.
const overlaps = (a, b) => a.left < b.right - 1 && a.right > b.left + 1 && a.top < b.bottom - 1 && a.bottom > b.top + 1;
/**
 * The first act: the title, the buttons, the versions and the ruby, none over
 * another. A low window scrolls, and there a much larger text may stand on
 * the ruby, which is dark behind it.
 */
function checkFirst(got, isLow, isLargeText = false) {
  const { viewport, title, buttons, versions, schemes, samples, ruby } = got;
  assert.ok(got.scroll <= viewport.width, `no overall horizontal scroll (${got.scroll} px)`);
  const stone = { left: ruby.x - ruby.radius, right: ruby.x + ruby.radius, top: ruby.y - ruby.radius, bottom: ruby.y + ruby.radius };
  const parts = [['the ruby', stone], ...title.map((line) => ['the title', line]), ...buttons.map((button) => ['a button', button]), ['the versions', versions], ...schemes.map((box) => ['the paints', box])];
  for (const [i, [what, part]] of parts.entries()) {
    if (!i && isLargeText) continue;
    if (i) assert.ok(part.left >= 0 && part.right <= viewport.client + 0.5, `${what} is cut at the edge of the screen (${part.left.toFixed(0)} to ${part.right.toFixed(0)})`);
    for (const [other, box] of parts.slice(i + 1)) assert.ok(!overlaps(part, box), `${what} and ${other} lie over each other`);
    if (!isLow) assert.ok(part.bottom <= viewport.height, `${what} ends at ${part.bottom.toFixed(0)} px, below the first screen of ${viewport.height} px`);
  }
  for (const [i, sample] of samples.slice(1).entries()) {
    const before = samples[i], middle = ({ top, bottom }) => (top + bottom) / 2;
    assert.ok(sample.left >= before.right && Math.abs(middle(sample) - middle(before)) <= 1, 'the word and the samples of paint stand in one row');
  }
  if (isLow) return;
  assert.ok(stone.top >= got.header.bottom && stone.bottom <= viewport.height, 'the first screen holds the whole ruby');
}

async function checkLayout(page, phone, isMoving = false) {
  const got = await measure(page);
  const { viewport, header } = got;
  checkFirst(got, false);
  assert.equal(...got.positions, 'the menu button goes where the header goes');
  for (const edge of ['left', 'right']) assert.ok(Math.abs(got.footer[edge] - header[edge]) <= 1, `the plate at the foot and the header share the ${edge} edge`);
  assert.ok(got.left.length >= 10, 'the title, the buttons, the versions, the headings and the Ruby are measured');
  assert.equal(got.isMoving, isMoving, `the page ${isMoving ? 'moves' : 'is one of pictures'}`);
  for (const [name, left] of got.left) assert.ok(Math.abs(left - header.left) <= 1, `${name} starts at ${left}, not at the common left edge ${header.left}`);
  assert.ok(got.plate.left >= 20 && got.plate.right <= viewport.client - 20 && got.plate.bottom <= got.footer.top, 'the plate with the asks stands inside the window and above the one at the foot');
  // On a phone the cover begins over the end of the last scene.
  if (!isMoving) for (const [i, { name, act, picture }] of got.acts.entries()) {
    const end = Math.min(act.bottom, got.acts[i + 1]?.picture.top ?? Infinity);
    assert.ok(picture && picture.left <= 0.5 && picture.right >= viewport.client - 0.5 && picture.top <= act.top + 0.5 && picture.bottom >= end - 0.5, `the picture of ${name} covers its act`);
  }
  for (const [name, height] of got.controls) assert.ok(height >= 24, `${name}: a target of ${height} px, under 24`);
  const limit = HEIGHT[isMoving ? 'moving' : 'pictures'][phone ? 'phone' : 'pc'];
  assert.ok(got.height <= limit, `the page is ${got.height} px high, over ${limit}`);
}

// What a clock or the scroll position moves, and the layers of the lights
// after the load that are there
const animations = (page) => page.evaluate(() => document.getAnimations().map((a) => {
  const { endTime, iterations } = a.effect.getComputedTiming(), target = a.effect.target;
  return { clock: a.timeline instanceof DocumentTimeline, painted: !!target.closest('.engine-layer[data-paint]'), end: Number(endTime), iterations, target: `${target.tagName} ${target.className}` };
}));
const layers = (page) => page.evaluate(() => {
  const lit = document.querySelector('.photo .lit'), image = lit.querySelector('img'), style = getComputedStyle(lit);
  return {
    extra: [...document.querySelectorAll('.photo > :not(.lit, noscript), .photo .patch')].filter((element) => element.checkVisibility()).length,
    isWhole: style.visibility === 'visible' && style.maskImage === 'none' && style.opacity === '1' && image.complete && image.naturalWidth > 0,
  };
});
const FINISHED = { extra: 0, isWhole: true };

async function checkMotion(page, reduced) {
  if (reduced) {
    await page.waitForFunction(() => document.querySelector('.photo .lit img').complete);
    await page.waitForTimeout(300);
    assert.deepEqual(await animations(page), [], 'reduced motion stops every animation');
    assert.deepEqual(await layers(page), FINISHED, 'reduced motion shows the finished picture');
    return;
  }
  await page.waitForFunction(() => document.documentElement.dataset.lights === 'on');
  const moving = await animations(page);
  assert.ok(moving.length >= 10, `the lights of the first act go on after the load (${moving.length} animations)`);
  for (const a of moving) assert.ok(a.clock && a.painted && a.iterations === 1 && a.end <= MOTION_END, `the lights are painted layers of the first act, run once and for ${MOTION_END} ms at most: ${JSON.stringify(a)}`);
  await page.waitForTimeout(MOTION_END);
  assert.deepEqual(await animations(page), [], `nothing moves on its own ${MOTION_END} ms after the load`);
  assert.deepEqual(await layers(page), FINISHED, 'the lights end in the finished photograph');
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
    await Promise.all([...photo.querySelectorAll('img')].map((image) => image.decode()));
    return patches.map((patch) => {
      const { x, y, width, bottom } = patch.getBoundingClientRect();
      return { x, y, width, height: Math.min(bottom, innerHeight) - y };
    });
  });
  await page.addStyleTag({ content: 'header, .see, .shade, [data-only="lit"] .patch, [data-only="dark"] .lit { visibility: hidden !important }' });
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

// The page of pictures: nothing of the moving part is asked for, a press and
// another paint work, and every act has its picture.
async function checkStill(page, asked) {
  const { ruby } = await measure(page);
  await page.mouse.click(ruby.x, ruby.y);
  await page.locator('.schemes input').nth(1).check({ force: true });
  await page.waitForFunction(() => {
    const images = [...document.querySelectorAll('.photo .lit img')];
    return images.length === 1 && images[0].currentSrc.includes(`-${document.querySelector('.schemes input:checked').value}-`);
  });
  await checkPictures(page);
  assert.deepEqual(asked.filter((url) => MOVING.test(url)), [], 'nothing of the moving part is loaded');
  assert.equal(await page.locator('.drawn').count(), 0);
}
async function checkPictures(page) {
  for (const name of ['.scene-still', '.cover']) {
    for (const picture of await page.locator(name).all()) {
      await picture.scrollIntoViewIfNeeded();
      await picture.locator('img').first().evaluate((el) => el.decode());
    }
  }
  const { acts } = await measure(page);
  for (const { name, loaded } of acts) assert.ok(loaded, `the picture of ${name} is there`);
  await page.evaluate(() => scrollTo(0, 0));
}

/** A printed page has the words, dark on white, and no picture. */
async function checkPrint(page) {
  await page.emulateMedia({ media: 'print' });
  const got = await page.evaluate((scenes) => {
    const isSeen = (q) => document.querySelector(q).checkVisibility();
    const words = ['.home h1', ...scenes.map((name) => `.scene-${name} h2`), '#agent h2', '#ask-docs-text', '#agent .ask:last-child summary', '.home-versions'];
    const color = (q) => getComputedStyle(document.querySelector(q)).color;
    return {
      painted: [...document.querySelectorAll('.home [data-paint], .home :is(button, form, [data-ask], [data-app]), .schemes, .data-plate [data-paint]')].filter((el) => el.checkVisibility()).length,
      lost: words.filter((q) => !isSeen(q)), light: words.filter((q) => color(q) !== 'rgb(0, 0, 0)'),
      height: document.documentElement.scrollHeight,
    };
  }, SCENES);
  await page.emulateMedia({ media: 'screen' });
  assert.equal(got.painted, 0, 'a printed page has no painted layer and nothing to press');
  assert.deepEqual([got.lost, got.light], [[], []], 'a printed page has its words, dark on white');
  assert.ok(got.height < 2000, `a printed page has no empty acts (${got.height} px)`);
}

/** No word is cut at an edge of the window, or stands outside its part. */
async function checkCuts(page, what, parts = '.see, .scene, .home .ask-plate, .data-plate, header.header') {
  const cut = await page.evaluate((acts) => {
    const found = [], { clientWidth } = document.documentElement;
    for (const act of document.querySelectorAll(acts)) {
      const box = act.getBoundingClientRect(), walker = document.createTreeWalker(act, NodeFilter.SHOW_TEXT);
      for (let node = walker.nextNode(); node; node = walker.nextNode()) {
        const element = node.parentElement;
        if (!node.data.trim() || element.closest('.sr-only, noscript, [hidden]') || !element.checkVisibility()) continue;
        const range = document.createRange(), line = element.closest('.phrase');
        range.selectNodeContents(node);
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

/** The logo, the links and the buttons of the header stand beside each other, also when the root has a larger text. */
async function checkHeader(page, what, least) {
  const { width, items } = await page.evaluate(() => ({
    width: innerWidth,
    items: [...document.querySelectorAll('.site-header > *, button.site-menu-button')].filter((el) => el.checkVisibility()).map((el) => {
      const { left, right } = el.getBoundingClientRect();
      return { name: el.className.split(' ').at(-1), left, right };
    }),
  }));
  assert.ok(items.length >= least, `${what}: the header holds ${items.length} things`);
  for (const [i, { name, left, right }] of items.entries()) {
    assert.ok(left >= 0 && right <= width, `${what}: "${name}" is cut at the edge of the header`);
    for (const other of items.slice(i + 1)) assert.ok(right <= other.left + 1 || left >= other.right - 1, `${what}: "${name}" lies over "${other.name}" in the header`);
  }
}

// ---- The asks ----
const MENU = '#site__sidebar', GOAL = 'One <b>gateway</b> & 3 keys', IDS = Object.keys(ASKS.en);
/** The menu has opened or closed, and ask.js knows it. */
const isOpen = (page, value = true) => page.waitForFunction(([q, want]) => document.querySelector(q).matches(':popover-open') === want && document.querySelector('header.header').inert === want, [MENU, value]);
/** Until everything stands where the last press has put it: the page scrolls in the next frame. */
const rests = (page) => page.evaluate(() => new Promise((resolve) => { requestAnimationFrame(() => requestAnimationFrame(resolve)); }));
/** The open rows of a plate by their asks, what has the focus, and what cannot be reached */
const stateOf = (page, id) => page.evaluate(([q, plate]) => {
  const at = document.activeElement, nameOf = (row) => (row.matches('.own') ? 'the own words' : row.querySelector('.ask-body').id.replace(/^\w+?-/, ''));
  const focus = at.matches('input') ? 'the field' : at.matches('.ask-plate') ? 'the plate' : at.matches('summary') ? nameOf(at.parentElement) : at.matches('.ask-text') ? `the text of ${nameOf(at.closest('.ask'))}` : at.className;
  return {
    rows: [...document.querySelectorAll(`#${plate} .ask`)].filter((row) => row.open).map(nameOf).join(),
    focus: document.querySelector(q).contains(at) ? focus : `${at.tagName} outside the menu`,
    inert: ['header.header', 'button.site-menu-button', '.main-frame', '.site-footer'].filter((part) => document.querySelector(part).inert).length, scroll: scrollY,
  };
}, [MENU, id]);
const openMenu = async (page) => {
  await page.locator('button.site-menu-button').click();
  await isOpen(page);
  await rests(page);
};
const closeMenu = async (page, way = 'Escape') => {
  if (way === 'Escape') await page.keyboard.press('Escape');
  else if (way === 'the step back') await page.goBack();
  else await page.locator('.shut').click();
  await isOpen(page, false);
  // The step that the open menu had is gone, so that the next one leaves the page.
  await page.waitForFunction(() => !history.state?.menu);
};

/**
 * What is pressed for an ask opens the menu at it. The button of the menu,
 * Escape or the browser's step back closes it, and the reader is where they were. With the keyboard, the
 * focus is on a row, where it can be seen. The field has it after a press on
 * the tube, but not on a phone, whose keyboard would cover the rows.
 */
async function checkPresses(page, isWide, isMoving) {
  const canWrite = await page.evaluate(() => matchMedia('(hover: hover)').matches);
  const presses = await page.locator(isMoving ? '.see [data-ask]' : '.home [data-ask]').all();
  const url = page.url();
  assert.equal(presses.length, 4 + (isMoving ? 0 : SCENES.length), 'the tube, what stands below it, and the tubes of the scenes');
  for (const [i, press] of presses.entries()) for (const way of ['click', i % 2 ? 'Enter' : 'Space']) {
    const ask = await press.getAttribute('data-ask'), isTube = await press.evaluate((el) => el.matches('.tube')), what = `${way} on "${(await press.textContent()).trim()}"`;
    assert.equal(await press.getAttribute('role'), 'button', `${what}: with scripts it is a button`);
    await press.scrollIntoViewIfNeeded();
    const before = await page.evaluate(() => scrollY);
    if (way === 'click') await press.click();
    else {
      await press.focus();
      await page.keyboard.press(way);
    }
    await isOpen(page);
    const moves = await page.evaluate((q) => document.querySelector(q).getAnimations().map((a) => `${a.transitionProperty} ${a.effect.getComputedTiming().endTime}`), MENU);
    assert.deepEqual(moves, isMoving ? [`transform ${COVER_CLOSES}`] : [], `${what}: the cover ${isMoving ? 'closes once' : 'is there at once'}`);
    await page.waitForFunction((q) => !document.querySelector(q).getAnimations().length, MENU);
    const now = await stateOf(page, 'menu');
    assert.equal(now.rows, ask || (isWide ? IDS[0] : ''), `${what}: the row that is open`);
    const focus = isTube && !ask && canWrite ? 'the field' : way !== 'click' ? ask || IDS[0] : ask ? `the text of ${ask}` : 'the plate';
    assert.equal(now.focus, focus, `${what}: the focus`);
    assert.equal(now.inert, 4, `${what}: nothing behind the menu can be reached`);
    if (ask) {
      const [title, line, shut] = await page.evaluate((id) => {
        const row = document.getElementById(`menu-${id}`).parentElement;
        return [row.querySelector('summary'), row.querySelector('.line'), document.querySelector('.shut')].map((el) => { const { top, bottom, left, right } = el.getBoundingClientRect(); return { top, bottom, left, right }; });
      }, ask);
      assert.ok(title.top >= 0 && line.bottom <= page.viewportSize().height && !overlaps(title, shut), `${what}: the title and the start of its text are on the screen, clear of the button that closes the menu`);
    }
    await closeMenu(page, way !== 'click' ? 'the button' : i % 2 ? 'Escape' : 'the step back');
    assert.equal(page.url(), url, `${what}: a closed menu leaves the reader on the page`);
    await page.waitForFunction((el) => el === document.activeElement, await press.elementHandle(), { timeout: 2000 }).catch(() => assert.fail(`${what}: the focus does not come back to it`));
    const after = await stateOf(page, 'menu');
    assert.deepEqual([after.scroll, after.inert], [before, 0], `${what}: a closed menu leaves the page where it was`);
  }
}

/**
 * The menu is a step of its own in the browser's history: it is open at that
 * step and closed at every other one, however the reader comes there. A closed
 * menu leaves the page where it was, also after the reader has read on.
 */
async function checkSteps(page, start, url) {
  const press = () => page.evaluate(() => document.querySelector('button.site-menu-button').click()); // It can be above the window.
  const goDown = async (top) => { await page.evaluate((y) => scrollTo({ top: y, behavior: 'instant' }), top); await rests(page); };
  const expect = async (what, isMenu, place) => {
    await isOpen(page, isMenu).catch(() => assert.fail(`${what}: the menu is not ${isMenu ? 'open' : 'closed'}`));
    await page.waitForFunction((want) => Boolean(history.state?.menu) === want, isMenu);
    await rests(page);
    await rests(page);
    const y = await page.evaluate(() => scrollY);
    if (!isMenu) assert.ok(Math.abs(y - place) <= 1, `${what}: the page goes from ${place} to ${Math.round(y)} px`);
  };
  const reaches = {
    'a step forward': async () => { await closeMenu(page, 'the button'); await page.goForward(); },
    'the page loaded again': () => page.reload(),
    'another page and a step back': async () => { await page.locator('.exits a').first().click(); await page.waitForURL((at) => at.href !== url); await page.goBack(); await page.waitForURL(url); },
  };
  for (const [i, [what, reach]] of Object.entries(reaches).entries()) {
    await page.goto(start);
    await page.goto(url);
    await goDown(700);
    await press();
    await expect(`${what}, before it`, true);
    await reach();
    await expect(what, true);
    const way = ['the step back', 'the button', 'Escape'][i];
    await closeMenu(page, way);
    await expect(`${what}, then ${way}`, false, 700);
    await goDown(1600);
    await press();
    await expect(`${what}, further down`, true);
    await closeMenu(page, way);
    await expect(`${what}, further down, then ${way}`, false, 1600);
    await page.goBack();
    await page.waitForURL(start);
  }
  // The window turns under the open menu, and page.js takes the page to the same part again.
  const { width, height } = page.viewportSize();
  await page.goto(url);
  await goDown(1600);
  await press();
  await expect('before the window turns', true);
  await page.setViewportSize({ width: height, height: width });
  await page.waitForTimeout(800);
  const place = await page.evaluate(() => scrollY);
  assert.ok(Math.abs(place - 1600) > 50, 'the page has another place in a window that has turned');
  await closeMenu(page, 'the button');
  await expect('a window that has turned under the menu', false, place);
}

/** One row is open at a time, and the pressed one stays where it is. In a wide window one is always open, and the plate keeps its size. */
async function checkRows(page, id, isWide) {
  const plate = page.locator(`#${id}`), sizes = new Set();
  const place = (summary) => summary.evaluate((el) => {
    const { top, bottom } = el.getBoundingClientRect(), { width, height } = el.closest('.ask-plate').getBoundingClientRect();
    return { top, bottom, plate: `${Math.round(width)}x${Math.round(height)}`, isAtStart: (el.closest('[popover]') ?? document.documentElement).scrollTop === 0 };
  });
  for (const i of [1, 4, 3, IDS.length - 1, 0, 2]) {
    const summary = plate.locator('.ask:not(.own) summary').nth(i), what = `#${id}: the row ${IDS[i]}`;
    await summary.scrollIntoViewIfNeeded();
    for (const isAgain of [false, true]) {
      const before = await place(summary);
      await summary.click();
      await rests(page);
      const now = await place(summary);
      assert.equal((await stateOf(page, id)).rows, isAgain && !isWide ? '' : IDS[i], `${what}: the open rows after ${isAgain ? 'a second' : 'a'} press`);
      // Nothing is above the start of the menu that could take the place of a row that closes.
      const isKept = Math.abs(now.top - before.top) <= 1 || (now.isAtStart && now.top >= 0 && now.bottom <= page.viewportSize().height);
      assert.ok(isKept, `${what} goes from ${before.top.toFixed(0)} to ${now.top.toFixed(0)} px after ${isAgain ? 'a second' : 'a'} press`);
      sizes.add(now.plate);
    }
    if (!isWide) await summary.click();
  }
  if (isWide) assert.equal(sizes.size, 1, `#${id}: the plate changes its size with its rows: ${[...sizes].join(', ')}`);
}

// Notes what the page gives to the clipboard, which only Chromium lets a program read.
const noteCopies = (page) => page.evaluate(() => {
  const own = navigator.clipboard.writeText.bind(navigator.clipboard);
  navigator.clipboard.writeText = (text) => { window.copied = text; return own(text); };
});
async function checkCopied(page, engine, text, what) {
  assert.equal(await page.evaluate(() => window.copied), text, `${what}: the copied text`);
  if (engine === chromium) assert.equal(await page.evaluate(() => navigator.clipboard.readText()), text, `${what}: the text on the clipboard`);
}
// The places of everything on a plate, which a copy must not move
const places = (page, id) => page.evaluate((plate) => JSON.stringify([...document.querySelectorAll(`#${plate}, #${plate} :is(summary, .ask-text, .ask-actions > *)`)].filter((el) => el.checkVisibility()).map((el) => { const { left, top, width, height } = el.getBoundingClientRect(); return [left, top, width, height].map(Math.round); })), id);

/** Every button copies the text of its row, to the letter, and says so. */
async function checkAskCopies(page, engine, id, lang) {
  const { copy, copied } = HOME[lang], plate = page.locator(`#${id}`), status = plate.locator('[role="status"]');
  let last;
  for (const [i, ask] of IDS.entries()) {
    const row = plate.locator('.ask:not(.own)').nth(i), button = row.locator('button'), what = `#${id} ${ask}`;
    if (!await row.evaluate((el) => el.open)) await row.locator('summary').click();
    await button.scrollIntoViewIfNeeded();
    await rests(page);
    const before = await places(page, id);
    await button.click();
    await page.waitForFunction((el) => el.dataset.state === 'done', await button.elementHandle());
    await checkCopied(page, engine, askText(lang, ask), what);
    assert.deepEqual([(await button.textContent()).trim(), await status.textContent()], [copied, copied], `${what}: the button and the status say that it is copied`);
    assert.equal(await places(page, id), before, `${what}: a copy moves nothing`);
    if (last) assert.equal((await last.textContent()).trim(), copy, `${what}: the button before it has its label again`);
    const apps = await row.locator('[data-app]').evaluateAll((links) => links.map((link) => link.href));
    assert.deepEqual(apps, [claudeLink, codexLink].map((link) => link(askText(lang, ask))), `${what}: the links to an app hand over the same text`);
    last = button;
  }
  await page.waitForFunction((el) => !el.dataset.state, await last.elementHandle(), { timeout: 5000 });
  assert.deepEqual([(await last.textContent()).trim(), await status.textContent()], [copy, ''], `#${id}: the label comes back after a while`);
}

/** The own words of the reader: with Enter, with the ruby, and without any */
async function checkOwn(page, engine, id, lang) {
  const { first, goal, open, rest } = OWN[lang], plate = page.locator(`#${id}`), field = plate.locator('input'), row = plate.locator('.own');
  assert.ok(!await row.isVisible(), `#${id}: there is no row for the own words before there are some`);
  for (const [words, way] of [[`  ${GOAL} `, 'Enter'], [`${GOAL} 2`, 'the ruby'], ['   ', 'Enter'], ['', 'the ruby']]) {
    const what = `#${id}: "${words}" with ${way}`, text = [first, words.trim() ? goal + words.trim() : open, ...rest].join('\n');
    await field.fill(words);
    if (way === 'Enter') await field.press('Enter');
    else await plate.locator('form button').click();
    await page.waitForFunction((el) => el.dataset.state === 'done', await row.locator('button').elementHandle());
    await checkCopied(page, engine, text, what);
    assert.equal((await stateOf(page, id)).rows, 'the own words', `${what}: the open row`);
    assert.ok(await row.locator('.ask-text').isVisible() && await row.locator('.ask-text').textContent() === text, `${what}: the reader sees the text that is copied`);
  }
}

/** A browser that refuses the clipboard: the text itself, selected */
async function checkRefused(page, id, lang) {
  const { failed, select } = HOME[lang], plate = page.locator(`#${id}`), ask = plate.locator('.ask:not(.own)').nth(3);
  await page.evaluate(() => { navigator.clipboard.writeText = () => Promise.reject(new Error('refused')); });
  if (!await ask.evaluate((el) => el.open)) await ask.locator('summary').click();
  for (const [button, press] of [[ask.locator('button'), (button) => button.click()], [plate.locator('.own button'), () => plate.locator('input').press('Enter')]]) {
    await press(button);
    await page.waitForFunction((el) => el.dataset.state === 'failed', await button.elementHandle());
    assert.deepEqual([(await button.textContent()).trim(), await plate.locator('[role="status"]').textContent()], [failed, select], 'the button and the status say that nothing was copied');
    // Its lines may stand further apart than those of the text.
    const [selected, text] = await button.evaluate((el) => [getSelection().toString(), document.getElementById(el.dataset.copy).textContent].map((words) => words.replace(/\s/g, '')));
    assert.equal(selected, text, 'the text to copy by hand is selected');
    await page.mouse.click(2, 300);
    assert.equal(await button.getAttribute('data-state'), null, 'a click elsewhere ends the failure');
  }
  await page.evaluate(() => { delete navigator.clipboard.writeText; });
}

/** From the first screen to a copied text and back, with the keyboard alone */
async function checkKeyboard(page, engine, isWide) {
  // WebKit goes to links with this key only.
  const next = () => page.keyboard.press(engine === webkit ? 'Alt+Tab' : 'Tab', { delay: 60 });
  const at = () => page.evaluate((q) => {
    const el = document.activeElement;
    return { isInMenu: document.querySelector(q).contains(el), isNowhere: el === document.body, name: el.dataset.copy ?? el.dataset.ask ?? (el.matches('summary') ? 'a row' : el.className) };
  }, MENU);
  const goTo = async (name) => {
    for (let i = 0; i < 25; i++) {
      await next();
      if ((await at()).name === name) return;
    }
    assert.fail(`the Tab key does not reach "${name}"`);
  };
  await goTo(''); // the first tube
  await page.keyboard.press('Enter');
  await isOpen(page);
  await rests(page);
  await page.keyboard.type(GOAL);
  await page.keyboard.press('Enter');
  await page.waitForFunction(() => document.querySelector('#menu .own button').dataset.state === 'done');
  await goTo('menu-words');
  await goTo('a row');
  await page.keyboard.press('Enter');
  await rests(page);
  assert.equal((await stateOf(page, 'menu')).rows, IDS[0], 'the Enter key opens the first row');
  await goTo(`menu-${IDS[0]}-text`);
  await page.keyboard.press('Space');
  await page.waitForFunction((id) => document.querySelector(`[data-copy="${id}"]`).dataset.state === 'done', `menu-${IDS[0]}-text`);
  const way = [];
  for (let i = 0; i < 26; i++) {
    await next();
    const now = await at();
    assert.ok(now.isInMenu || now.isNowhere, `the Tab key leaves the open menu for "${now.name}"`);
    way.push(now.name);
  }
  for (const name of ['language-link', 'shut']) assert.ok(way.includes(name), `the Tab key does not reach the ${name} of the menu`);
  await closeMenu(page);
  await page.waitForFunction(() => document.activeElement.matches('.home-actions > .tube'));
}

/** However far the menu is scrolled, nothing that can be pressed is beside the button that closes it, where a finger could take one for the other. */
async function checkShut(page) {
  const beside = await page.evaluate((q) => {
    const menu = document.querySelector(q), { left, right, top, bottom } = menu.querySelector('.shut').getBoundingClientRect(), found = new Set();
    for (let y = 0; y <= menu.scrollHeight - menu.clientHeight; y += 8) {
      menu.scrollTop = y;
      for (const x of [left - 24, left - 4, right + 2]) for (const at of [top, (top + bottom) / 2, bottom]) {
        const near = document.elementFromPoint(Math.min(x, innerWidth - 1), at)?.closest('button:not(.shut), input, summary, a');
        if (near) found.add(`${near.tagName} ${near.className} "${near.textContent.trim()}"`);
      }
    }
    menu.scrollTop = 0;
    return [...found];
  }, MENU);
  assert.deepEqual(beside, [], 'the button that closes the menu stands alone');
}

/** With the colors of the system, the rubies that are pressed and the lamps of the rows stay. */
async function checkForcedColors(page) {
  await page.emulateMedia({ forcedColors: 'active' });
  const [jewels, lamps, lost] = await page.evaluate((q) => {
    const seen = [...document.querySelectorAll(`${q} :is(.jewel, .lamp)`)].filter((el) => el.checkVisibility());
    return [seen.filter((el) => el.matches('.jewel')).length, seen.filter((el) => el.matches('.lamp')).length, seen.filter((el) => getComputedStyle(el).backgroundImage === 'none').length];
  }, MENU);
  assert.deepEqual([jewels, lamps, lost], [1, IDS.length, 0], 'the menu has the ruby of its field and the lamp of each row, and none is lost with forced colors');
  await page.emulateMedia({ forcedColors: 'none' });
}

/** The menu in a window: no word is cut, and nothing goes past its edges. */
async function checkMenuFits(page, what) {
  await page.locator('.chips [data-ask="route"], .chips [data-ask="docker"]').first().click();
  await isOpen(page);
  await rests(page);
  await checkCuts(page, `in the menu ${what}`, '#menu, .exits');
  assert.ok(await page.evaluate((q) => { const menu = document.querySelector(q); return menu.scrollWidth <= menu.clientWidth; }, MENU), `the menu scrolls sideways ${what}`);
  await closeMenu(page);
}

/**
 * The words on the plates and in the menu against the pictures behind them.
 * Every line is read where it is whole in the window, below the upper edge of
 * the menu. Those of the first two acts are read by check-home-3d.mjs.
 */
async function checkContrast(page, parts) {
  const { height } = page.viewportSize(), edge = 80;
  for (const part of parts) {
    let left = (await page.evaluate(linesOf, { parts: part })).map((_, i) => i);
    assert.ok(left.length >= 3, `${part} has ${left.length} lines of words`);
    while (left.length) {
      const { text, top } = (await page.evaluate(linesOf, { parts: part }))[left[0]];
      await page.locator(part).evaluate((el, by) => { (el.closest('[popover]') ?? document.documentElement).scrollTop += by; }, Math.floor(top - edge));
      await rests(page);
      const lines = await page.evaluate(linesOf, { parts: part });
      const read = left.filter((i) => lines[i].top >= edge - 1 && lines[i].top + lines[i].height <= height);
      assert.ok(read.length, `${part}: "${text}" cannot be read whole in the window`);
      const hidden = await page.addStyleTag({ content: 'body :not([data-paint], [data-paint] *), ::placeholder { color: transparent !important; text-decoration-color: transparent !important } .icon { visibility: hidden !important }' });
      const png = await page.screenshot({ scale: 'css' });
      await hidden.evaluate((element) => element.remove());
      const measured = await contrasts(png, read.map((i) => lines[i]));
      assert.equal(measured.length, read.length, `${part}: every line that is read has something behind it`);
      for (const { text: words, contrast } of measured) assert.ok(contrast >= 4.5, `${part}: "${words}" has a contrast of ${contrast.toFixed(2)} with what is behind it, under 4.5`);
      left = left.filter((i) => !read.includes(i));
    }
  }
}

/** Without scripts, what is pressed leads to its row on the cover. The rows open, and their texts can be selected. What would do nothing is gone. */
async function checkNoScript(page, lang) {
  assert.equal(await page.locator('.home :is(button, form, [data-app]):visible').count(), 0, 'nothing to press that needs scripts');
  assert.equal(await page.locator('.schemes').isVisible(), false, 'no paint to choose without JavaScript');
  for (const press of await page.locator('.home [data-ask]').all()) {
    const ask = await press.getAttribute('data-ask');
    await press.click();
    await page.waitForURL((url) => url.hash === (ask ? `#ask-${ask}` : '#agent'));
    const plate = await page.locator('#agent h2').boundingBox(), row = ask && page.locator('#agent summary', { hasText: ASKS[lang][ask][0] }), box = ask && await row.boundingBox();
    const isSeen = ({ y, height }) => y >= 0 && y + height <= page.viewportSize().height;
    assert.ok(isSeen(ask ? box : plate), `without scripts, "${(await press.textContent()).trim()}" leads to ${ask ? 'its row' : 'the plate'}`);
  }
  for (const ask of ['debug', 'install']) {
    const summary = page.locator('#agent summary', { hasText: ASKS[lang][ask][0] }), text = page.locator(`#ask-${ask}-text`);
    if (!await text.isVisible()) await summary.click();
    assert.ok(await text.isVisible() && await text.evaluate((el) => getComputedStyle(el).userSelect !== 'none'), `without scripts, the row ${ask} opens and its text can be selected`);
    assert.equal(await page.locator('#agent .ask[open]').count(), 1, 'one row is open');
  }
  assert.deepEqual(await layers(page), FINISHED, 'the first picture is finished without JavaScript');
  await checkPictures(page);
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

/** The ways out: for whoever wants to read, in the menu, beside the versions and on the plate at the foot */
async function followLinks(page, route) {
  const prefix = route === '/ja/' ? '/ja' : '', other = prefix ? '/' : '/ja/';
  const destinations = [['.exits', `${prefix}/docs/`], ['.exits', other], ['.data-plate', `${prefix}/docs/`], ['.data-plate', `${prefix}/llms.txt`]];
  if (await page.locator('.home-versions a[href^="/v2/"]').count()) destinations.push(['.home-versions', `/v2${prefix}/`]);
  for (const [from, href] of destinations) {
    await page.goto(server.url + route);
    if (from === '.exits') await openMenu(page);
    await page.locator(`${from} a[href="${href}"]`).click();
    await page.waitForURL(new URL(href, server.url).href);
    if (!href.endsWith('.txt')) assert.ok(await page.locator('main h1#_top').isVisible(), `${href} opens a page`);
  }
}

// Photographs of the first act that do not come. The small blurred one of the
// HTML stays, or the dark one, and no mark of a broken picture is drawn.
async function checkMissing(page, missing, url) {
  await page.route(missing, (route) => route.abort());
  await page.goto(url);
  await page.waitForFunction(() => !('moving' in document.documentElement.dataset) || document.documentElement.dataset.lights === 'done', null, { timeout: 15_000 });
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
  const isMoving = await page.evaluate(() => 'moving' in document.documentElement.dataset), isAll = missing.test('/dark-');
  assert.deepEqual(got, { isBlurredThere: true, broken: 0, shown: isMoving && !isAll ? 'dark' : '', extra: 0 }, `without ${missing}`);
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

let states = 0;
let noScriptStates = 0;
let notFound = 0;
const failed = async (label, page, error) => {
  console.error(`check-home-interaction: ${label}`);
  const dir = path.join(site, 'build-screenshots/interaction');
  fs.mkdirSync(dir, { recursive: true });
  await page.screenshot({ path: path.join(dir, 'failure.png'), fullPage: true, scale: 'css' }).catch(() => {});
  throw error;
};
try {
  await Promise.all(engines.map(async (engine) => {
    const browser = await engine.launch();
    try {
      for (const route of routes) for (const viewport of patternsFor(engine.name())) {
        const phone = viewport.width === PHONE.width, lang = langOf(route);
        // The page has one palette: the theme of the system changes nothing,
        // which the light one shows once.
        for (const [colorScheme, reducedMotion] of [['light', 'reduce'], ['dark', 'reduce'], ['dark', 'no-preference']]) {
          const copy = engine === chromium;
          const reduced = reducedMotion === 'reduce';
          const context = await browser.newContext({
            viewport, colorScheme, reducedMotion,
            ...(phone && !reduced ? { isMobile: true, hasTouch: true } : {}), // no pointer that hovers
            ...(copy ? { permissions: ['clipboard-read', 'clipboard-write'] } : {}),
          });
          const page = await context.newPage();
          if (!reduced) await pretend(page);
          const errors = [], asked = [];
          page.on('pageerror', (error) => errors.push(error.message));
          page.on('request', (request) => asked.push(request.url()));
          try {
            await page.goto(server.url + route);
            assert.equal(await page.evaluate(() => getComputedStyle(document.body).backgroundColor), PAGE_COLOR, 'the page keeps its own palette');
            await checkMotion(page, reduced);
            await page.evaluate(() => document.fonts.ready);
            await checkLayout(page, phone, !reduced);
            if (!reduced) {
              assert.deepEqual(asked.filter((url) => MOVING.test(url) || /\/hand-/.test(url)), [], 'nothing of the moving part or of the cover is loaded before the reader goes down');
              await checkPresses(page, !phone, true);
              assert.deepEqual(asked.filter((url) => MOVING.test(url)), [], 'the menu loads nothing of the moving part');
              assert.ok(asked.some((url) => /\/hand-/.test(url)), 'the menu has the picture of the cover');
            } else if (colorScheme === 'light') {
              await checkPresses(page, !phone, false);
              await checkContrast(page, ['#agent', '.data-plate']);
              await openMenu(page);
              await checkContrast(page, ['#menu', '.exits']);
              await checkShut(page);
              if (engine === chromium) await checkForcedColors(page);
              await closeMenu(page);
              await checkStill(page, asked);
              await checkPrint(page);
              assert.deepEqual(errors, [], 'no page exception');
              await followLinks(page, route);
              await checkGuide(page, route, copy);
            } else {
              await checkKeyboard(page, engine, !phone);
              await page.goto(server.url + route);
              for (const id of ['agent', 'menu']) {
                if (id === 'menu') await openMenu(page);
                await noteCopies(page);
                await checkRows(page, id, !phone);
                await checkAskCopies(page, engine, id, lang);
                await checkOwn(page, engine, id, lang);
                await checkRefused(page, id, lang);
              }
              // Twice the text, with a copied text of the reader in the menu
              await page.evaluate(() => { document.documentElement.style.fontSize = '200%'; });
              await checkCuts(page, 'in the menu at 200% text', '#menu, .exits');
              await closeMenu(page);
              await checkCuts(page, 'at 200% text');
              assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'no horizontal scroll at 200% text');
            }
            // WebKit reports the prefetches of Astro that a navigation ends as errors.
            if (colorScheme === 'dark') assert.deepEqual(errors, [], 'no page exception');
            states++;
          } catch (error) {
            await failed(`${engine.name()} ${route} ${viewport.width}px ${colorScheme} ${reducedMotion}`, page, error);
          } finally {
            await context.close();
          }
        }
        // The words of the first act find their place in every window, on both pages.
        for (const [width, height] of WINDOWS) for (const reducedMotion of ['reduce', 'no-preference']) {
          const page = await browser.newPage({ viewport: { width, height }, reducedMotion });
          try {
            await pretend(page);
            await page.goto(server.url + route);
            await page.evaluate(() => document.fonts.ready);
            const got = await measure(page), isLow = height < 560;
            assert.equal(got.isMoving, reducedMotion !== 'reduce' && !isLow, 'a window that is high enough has the moving page');
            checkFirst(got, isLow);
            await checkCuts(page, `at ${width}x${height}`);
            await checkMenuFits(page, `at ${width}x${height}`);
          } catch (error) {
            await failed(`${engine.name()} ${route} ${width}x${height} ${reducedMotion}, the first act`, page, error);
          } finally {
            await page.close();
          }
        }
        // The menu and the browser's history, on the page of pictures: without a
        // graphics processor, the moving page takes seconds for each picture.
        {
          const page = await browser.newPage({ viewport, reducedMotion: 'reduce' });
          try {
            await checkSteps(page, `${server.url}${route}docs/`, server.url + route);
          } catch (error) {
            await failed(`${engine.name()} ${route} ${viewport.width}px, the menu and the history`, page, error);
          } finally {
            await page.close();
          }
        }
        // Twice the text in a narrow window, on this page and on one of the documentation
        if (phone) for (const width of [320, viewport.width]) for (const at of [route, `${route}guides/install/`]) {
          const page = await browser.newPage({ viewport: { width, height: 874 }, reducedMotion: 'reduce' }), what = `${at} at ${width}px`;
          try {
            await page.goto(server.url + at);
            await page.evaluate(() => document.fonts.ready);
            await checkHeader(page, what, 3);
            await page.evaluate(() => { document.documentElement.style.fontSize = '200%'; });
            await checkHeader(page, `${what} with 200% text`, 3);
            if (at !== route) continue;
            await checkCuts(page, `at ${width}px with 200% text`);
            assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `${what} with 200% text scrolls sideways`);
          } catch (error) {
            await failed(`${engine.name()} ${what}, the header and the words with 200% text`, page, error);
          } finally {
            await page.close();
          }
        }
        // No line of a button holds one word alone.
        if (phone && route === '/') {
          const page = await browser.newPage({ viewport: { width: 320, height: 640 }, reducedMotion: 'reduce' });
          try {
            await page.goto(server.url + route);
            await page.evaluate(() => document.fonts.ready);
            const lines = await page.evaluate(() => [...document.querySelectorAll('.home :is(.tube, .button) > span')].filter((label) => label.checkVisibility()).map((label) => {
              const range = document.createRange(), found = new Map(), walker = document.createTreeWalker(label, NodeFilter.SHOW_TEXT);
              for (let node = walker.nextNode(); node; node = walker.nextNode()) for (const { index, 0: word } of node.data.matchAll(/\S+/g)) {
                range.setStart(node, index);
                range.setEnd(node, index + word.length);
                const [{ bottom }] = range.getClientRects(), line = Math.round(bottom);
                found.set(line, [...found.get(line) ?? [], word]);
              }
              return [...found.values()].map((words) => words.join(' '));
            }));
            assert.equal(lines.length, 2 + SCENES.length, 'the tubes and the button of the ask that is open');
            for (const label of lines) assert.ok(label.every((line) => line.includes(' ')), `a word stands alone on a line of a button: ${label.join(' / ')}`);
          } catch (error) {
            await failed(`${engine.name()} ${route} 320px, the lines of the buttons`, page, error);
          } finally {
            await page.close();
          }
        }
        if (route === routes[0]) {
          const page = await browser.newPage({ viewport, reducedMotion: 'reduce' });
          try {
            await page.goto(server.url + route);
            await checkPatches(page);
          } catch (error) {
            await failed(`${engine.name()} ${route} ${viewport.width}px, the layers of the lights`, page, error);
          } finally {
            await page.close();
          }
        }
        if (route === routes[0]) for (const missing of [/\/(dark|see|gem\d|beam0)-/, /\/see-/]) for (const reducedMotion of ['reduce', 'no-preference']) {
          const page = await browser.newPage({ viewport, reducedMotion });
          try {
            await pretend(page);
            await checkMissing(page, missing, server.url + route);
          } catch (error) {
            await failed(`${engine.name()} ${route} ${viewport.width}px ${reducedMotion}, photographs that do not come`, page, error);
          } finally {
            await page.close();
          }
        }
        // Without WebGL 2, for a reader who has not asked for less motion
        if (route === routes[0]) {
          const page = await browser.newPage({ viewport }), asked = [];
          page.on('request', (request) => asked.push(request.url()));
          try {
            await page.addInitScript(() => { HTMLCanvasElement.prototype.getContext = () => null; });
            await page.goto(server.url + route);
            await page.waitForFunction(() => document.querySelector('.photo .lit img')?.complete && !document.getAnimations().length);
            assert.deepEqual(await layers(page), FINISHED, 'the finished photograph takes the place of the lights');
            await page.evaluate(() => document.fonts.ready);
            await checkLayout(page, phone);
            await checkStill(page, asked);
          } catch (error) {
            await failed(`${engine.name()} ${route} ${viewport.width}px without WebGL 2`, page, error);
          } finally {
            await page.close();
          }
        }
        if (route === routes[0]) {
          const context = await browser.newContext({ viewport });
          const page = await context.newPage();
          try {
            await page.goto(server.url + '/404.html');
            await page.evaluate(() => document.fonts.ready);
            if (await checkNotFound(page)) notFound++;
          } catch (error) {
            await failed(`${engine.name()} /404.html ${viewport.width}px`, page, error);
          } finally {
            await context.close();
          }
        }
        const context = await browser.newContext({ javaScriptEnabled: false, viewport });
        const page = await context.newPage();
        try {
          await page.goto(server.url + route);
          await page.evaluate(() => document.fonts.ready);
          await checkLayout(page, phone);
          await checkNoScript(page, lang);
          await checkGuide(page, route, false, false);
          noScriptStates++;
        } catch (error) {
          await failed(`${engine.name()} ${route} ${viewport.width}px without JavaScript`, page, error);
        } finally {
          await context.close();
        }
      }
    } finally {
      await browser.close();
    }
  }));
  // Text of twice the size through the setting of the browser, which the widths and heights of the styles follow
  const large = await chromium.launch({ args: ['--blink-settings=defaultFontSize=32,defaultFixedFontSize=26'] });
  try {
    if (engines.includes(chromium)) for (const route of routes) for (const [width, height] of LARGE_TEXT) for (const reducedMotion of ['reduce', 'no-preference']) {
      const page = await large.newPage({ viewport: { width, height }, reducedMotion });
      try {
        await pretend(page);
        await page.goto(server.url + route);
        await page.evaluate(() => document.fonts.ready);
        checkFirst(await measure(page), true, true);
        await checkCuts(page, 'with text of twice the size');
        await checkMenuFits(page, 'with text of twice the size');
      } catch (error) {
        await failed(`${route} ${width}x${height} ${reducedMotion} with text of twice the size`, page, error);
      } finally {
        await page.close();
      }
    }
  } finally {
    await large.close();
  }
} finally {
  await server.close();
}
console.log(`check-home-interaction: ${states} ${engines.map((engine) => engine.name()).join('/')} states and ${noScriptStates} without JavaScript; the first screen holds the title, what can be pressed, the versions and the ruby, on the moving page and on the page of pictures, also at ${WINDOWS.map((size) => size.join('x')).join(', ')}; no word is cut, also with text of twice the size, in the page or in the menu, and in the header nothing lies over anything else; without its photographs the first act keeps the small blurred one or the dark one; shared edges and the height of the page; the lights run once within ${MOTION_END} ms, only in painted layers of the first act, and end in the finished photograph; without motion, JavaScript or WebGL 2 every act has its picture, and nothing of the moving part is loaded; what is pressed for an ask opens the menu at it, and the focus comes back; the button that closes it stands alone; one row is open at a time, and the pressed one stays where it is; the buttons of ${IDS.length} asks in two places, and the own words of a reader, copy exactly their text, also with the keyboard alone, and select it where the clipboard is refused; without scripts the rows and their texts are there; the words on the plates have a contrast of 4.5 with the pictures behind them; six source snippets of the guide fit and copy exactly; the development notice shares the edges of the not-found content (${notFound} pattern(s))`);

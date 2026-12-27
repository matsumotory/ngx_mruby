// The home pages in the browsers (site/DESIGN.md, "The home page"): the
// place of the words and of the pictures, the lights after the load, the page
// of pictures, and the copy buttons. Then the way into the guides, and the
// not-found page. The way down through the moving page needs a graphics
// processor: check-home-3d.mjs. Its first screen is checked here, with a
// browser that says that it has one.
//
// The motion is checked against "The pictures of the home page": what a
// clock moves is in a painted layer of the first act, runs once and ends
// within five seconds in the finished photograph. Reduced motion, print, a
// page without JavaScript and a browser without WebGL 2 or without a graphics
// processor show the finished pictures and load nothing of the moving part.
//
//   node scripts/check-home-interaction.mjs [--engine chromium|webkit]
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { chromium, webkit } from 'playwright';
import sharp from 'sharp';
import { serve } from './lib/serve.mjs';
import { PHONE, patternsFor } from './lib/patterns.mjs';
import { themeColors } from './lib/tokens.mjs';
import { examples } from './lib/proxy-examples.mjs';
import { COMMAND as LINES, GUIDES, HOME } from '../src/home-page/text.mjs';

const site = path.resolve(new URL('..', import.meta.url).pathname);
const [option, only] = process.argv.slice(2);
assert.ok(!option || (option === '--engine' && ['chromium', 'webkit'].includes(only)), 'usage: check-home-interaction.mjs [--engine chromium|webkit]');
const engines = [chromium, webkit].filter((engine) => !only || engine.name() === only);
const server = await serve(path.join(site, 'dist'));
const routes = ['/', '/ja/'];
const COMMAND = LINES.join(' ');
// The command as a reader who copies it by hand gets it, with its line breaks
const COMMAND_BY_HAND = COMMAND.replaceAll('&& ', '&&\n');
// site/DESIGN.md, "The home page": the longest page, the moving one and the one of pictures
const HEIGHT = { moving: { pc: 5200, phone: 3950 }, pictures: { pc: 4200, phone: 3850 } };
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
const guidesOf = (route) => GUIDES[route === '/ja/' ? 'ja' : 'en'];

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
      header: one('.site-header'), footer: one('.footer-inner'),
      positions: ['header.header', 'button.site-menu-button'].map((q) => getComputedStyle(document.querySelector(q)).position),
      title: shown('.home h1 .phrase').map(box), buttons: shown('.home-actions > :is(.button, .quiet)').map(box), versions: one('.home-versions'), schemes: shown('.schemes').map(box), samples: shown('.schemes > *').map(box), ruby,
      left: ['.home h1 .phrase', '.home-actions > *', '.home-versions', '.scene h2 .phrase:first-child', '.ruby'].flatMap((q) => shown(q).map((el) => [q, start(el)])),
      plates: shown('.plates .rim').map(box), // the frames of the two plates
      acts: [['.see', '.frame', '.photo .lit img'], ...scenes.map((name) => [`.scene-${name}`, `.scene-${name} .scene-still`, `.scene-${name} .scene-still img`]), ['.hand', '.cover', '.cover img']]
        .map(([act, picture, images]) => ({ name: act, act: one(act), picture: shown(picture).map(box)[0], loaded: shown(images).length > 0 && shown(images).every((image) => image.complete && image.naturalWidth > 0) })),
      controls: shown('.home a, .home button, .home label').map((el) => [el.textContent.trim() || el.getAttribute('aria-label'), target(el)]),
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
  for (const edge of ['left', 'right']) assert.ok(Math.abs(got.footer[edge] - header[edge]) <= 1, `the footer and the header share the ${edge} edge`);
  assert.ok(got.left.length >= 10, 'the title, the buttons, the versions, the headings and the Ruby are measured');
  assert.equal(got.isMoving, isMoving, `the page ${isMoving ? 'moves' : 'is one of pictures'}`);
  for (const [name, left] of got.left) assert.ok(Math.abs(left - header.left) <= 1, `${name} starts at ${left}, not at the common left edge ${header.left}`);
  const [first, second] = got.plates;
  assert.ok(got.plates.length === 2 && Math.abs(first.left - second.left) <= 1 && Math.abs(first.right - second.right) <= 1 && first.bottom <= second.top, 'the two plates share both edges and follow each other');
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
    assert.ok(count > 1000 && sum / count <= PATCH_LIGHT, `${what} before its light is not from the picture that it lies on: it differs by ${(sum / count).toFixed(1)} of 255, over ${PATCH_LIGHT}`);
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
    const words = ['.home h1', ...scenes.map((name) => `.scene-${name} h2`), '#home-prompt', '#home-command', '.home-versions'];
    const color = (q) => getComputedStyle(document.querySelector(q)).color;
    return {
      painted: [...document.querySelectorAll('.home [data-paint], .home button, .schemes')].filter((el) => el.checkVisibility()).length,
      lost: words.filter((q) => !isSeen(q)), light: words.filter((q) => color(q) !== 'rgb(0, 0, 0)'),
      height: document.documentElement.scrollHeight,
    };
  }, SCENES);
  await page.emulateMedia({ media: 'screen' });
  assert.equal(got.painted, 0, 'a printed page has no painted layer and no button');
  assert.deepEqual([got.lost, got.light], [[], []], 'a printed page has its words, dark on white');
  assert.ok(got.height < 1600, `a printed page has no empty acts (${got.height} px)`);
}

// The command as text that the reader selects, in the words and the lines
// that the browser copies. A shell must read it to its end.
async function checkCommandByHand(page) {
  const text = (await page.evaluate(() => getSelection().toString())).trimEnd();
  assert.equal(text, COMMAND_BY_HAND, 'the command copied by hand keeps its line breaks');
  execFileSync('sh', ['-n'], { input: text });
}

/** No word is cut at an edge of the window, or stands outside its act. */
async function checkCuts(page, what) {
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
  }, '.see, .scene, .plates > section, .footer-inner, header.header');
  assert.deepEqual(cut, [], `a word is cut ${what}`);
}

/** The logo, the links and the buttons of the header stand beside each other, also when the root has a larger text. */
async function checkHeader(page, what) {
  const { width, items } = await page.evaluate(() => ({
    width: innerWidth,
    items: [...document.querySelectorAll('.site-header > *, button.site-menu-button')].filter((el) => el.checkVisibility()).map((el) => {
      const { left, right } = el.getBoundingClientRect();
      return { name: el.className.split(' ').at(-1), left, right };
    }),
  }));
  assert.ok(items.length >= 3, `${what}: the logo, the search and the menu are in the header`);
  for (const [i, { name, left, right }] of items.entries()) {
    assert.ok(left >= 0 && right <= width, `${what}: "${name}" is cut at the edge of the header`);
    for (const other of items.slice(i + 1)) assert.ok(right <= other.left + 1 || left >= other.right - 1, `${what}: "${name}" lies over "${other.name}" in the header`);
  }
}

// The places of everything that a press must not move, in the document
const places = (page) => page.evaluate(() => JSON.stringify([document.documentElement.scrollHeight, ...[...document.querySelectorAll('.home .button, .home-command button, .home-versions, .plates > section, .scene, .hand')].filter((el) => el.checkVisibility()).map((el) => { const r = el.getBoundingClientRect(); return [r.left, r.top + scrollY, r.width, r.height].map(Math.round); })]));

/** Presses the copy buttons, or only the one in the first screen, which a page that must not scroll has. */
async function checkCopy(page, engine, isFirstOnly = false) {
  const buttons = page.locator('.home button[data-copy]');
  assert.equal(await buttons.count(), 3);
  const prompt = await page.locator('#home-prompt').textContent();
  const shown = page.locator('#home-shown');
  const status = page.locator('#home-status');
  const copied = await status.getAttribute('data-copied'), failed = await status.getAttribute('data-failed');
  const read = (text) => page.waitForFunction(async (want) => (await navigator.clipboard.readText()) === want, text);
  for (const enlarged of isFirstOnly ? [false] : [false, true]) {
    if (enlarged) await page.evaluate(() => { document.documentElement.style.fontSize = '200%'; });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `no horizontal scroll at ${enlarged ? 200 : 100}% text`);
    await checkCuts(page, `at ${enlarged ? 200 : 100}% text`);
    const before = await places(page);
    for (const [i, key] of [[0, 'Enter'], [0, 'Space'], ...(isFirstOnly ? [] : [[1, null], [2, null]])]) {
      const button = buttons.nth(i);
      const label = await button.textContent();
      if (engine === chromium) await page.evaluate(() => navigator.clipboard.writeText(''));
      if (key) { await button.focus(); await page.keyboard.press(key); } else await button.click();
      await page.waitForFunction((el) => el.dataset.state === 'done', await button.elementHandle());
      if (engine === chromium) await read(i === 2 ? COMMAND : prompt);
      if (i < 2) assert.equal((await button.textContent()).trim(), copied, 'the pressed button says that it copied');
      assert.equal(await status.textContent(), copied, 'a status message says it to screen readers');
      assert.equal(await shown.isVisible(), i === 0, 'the first button shows the prompt that it copied');
      assert.equal(await places(page), before, 'a press moves nothing');
      if (i === 0) {
        const over = await page.evaluate(() => {
          const a = document.querySelector('#home-shown').getBoundingClientRect();
          return [...document.querySelectorAll('.home-actions .button')].filter((el) => el.checkVisibility()).some((el) => { const b = el.getBoundingClientRect(); return a.left < b.right + 7 && a.right > b.left && a.top < b.bottom + 7 && a.bottom > b.top; });
        });
        if (!enlarged) assert.ok(!over, 'the shown prompt stands 8px or more from the buttons');
        await page.keyboard.press('Escape');
        assert.ok(!(await shown.isVisible()), 'Escape closes the shown prompt');
      }
      await page.waitForFunction((el) => !el.dataset.state, await button.elementHandle(), { timeout: 5000 });
      assert.equal(await button.textContent(), label, 'the label comes back');
      assert.equal(await status.textContent(), '');
    }
  }
  await page.evaluate(() => { document.documentElement.style.fontSize = ''; });
  if (isFirstOnly) return;
  // The command, selected and copied with the keys of the browser
  await page.evaluate(() => getSelection().selectAllChildren(document.getElementById('home-command')));
  await checkCommandByHand(page);
  if (engine === chromium) {
    await page.keyboard.press('ControlOrMeta+c');
    await read(COMMAND_BY_HAND);
  }
  // A browser that refuses the clipboard: the text itself, selected
  await page.evaluate(() => Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: () => Promise.reject(new Error('refused')) } }));
  const before = await places(page);
  for (const i of [0, 1, 2]) {
    const button = buttons.nth(i);
    await button.click();
    await page.waitForFunction((el) => el.dataset.state === 'failed', await button.elementHandle());
    if (i < 2) assert.equal((await button.textContent()).trim(), failed, 'the pressed button says that it failed');
    assert.equal(await status.textContent(), await status.getAttribute('data-select'));
    if (i === 2) await checkCommandByHand(page);
    // Its sentences may stand on lines of their own.
    else assert.equal((await page.evaluate(() => getSelection().toString())).replace(/\s/g, ''), prompt.replace(/\s/g, ''), 'the text to copy by hand is selected');
    assert.equal(await places(page), before, 'a failure moves nothing');
    await page.mouse.click(2, 2);
    assert.equal(await button.getAttribute('data-state'), null, 'a click elsewhere ends the failure');
  }
  assert.ok(!(await shown.isVisible()), 'a click elsewhere closes the shown prompt');
}

async function checkGuide(page, route, copy, scripts = true) {
  const href = `${route === '/ja/' ? '/ja' : ''}${guidesOf(route).budget}`;
  const link = page.locator(`.scene-budget h2 a[href="${href}"]`);
  await link.focus();
  await page.keyboard.press('Enter');
  await page.waitForURL(new URL(href, server.url).href);
  const content = page.locator('.site-markdown-content');
  const blocks = content.locator('pre');
  const expected = ['route', 'usage', 'budget'].flatMap(id => [examples[id].nginx.code.trimEnd(), examples[id].ruby.code.trimEnd()]);
  assert.equal(await blocks.count(), 6, 'the linked guide retains all six snippets');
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

async function followLinks(page, route) {
  const homeUrl = server.url + route;
  const prefix = route === '/ja/' ? '/ja' : '';
  const inView = (el) => {
    const box = el.getBoundingClientRect();
    const header = document.querySelector('header.header').getBoundingClientRect();
    return box.top >= header.bottom - 1 && box.top < innerHeight;
  };
  await page.goto(homeUrl);
  await page.locator('.home-actions a[href="#docker"]').click();
  await page.waitForURL(homeUrl + '#docker');
  assert.ok(await page.locator('.home-command').evaluate(inView), 'the second button brings the command into view below the header');
  const destinations = [
    ...SCENES.map((name) => [`.scene-${name} h2`, prefix + guidesOf(route)[name]]),
    ['.home-docker', `${prefix}/guides/agent-proxy/#${prefix ? 'リクエストを送る' : 'send-a-request'}`],
    ['.site-header', `${prefix}/docs/`],
  ];
  if (await page.locator('.home-versions a[href^="/v2/"]').count()) destinations.push(['.home-versions', `/v2${prefix}/`]);
  for (const [from, href] of destinations) {
    await page.goto(homeUrl);
    await page.locator(`${from} a[href="${href}"]`).click();
    await page.waitForURL(new URL(href, server.url).href);
    if (href.includes('#')) assert.ok(await page.locator(':is(h2, h3):target').evaluate(inView), `${href}: the section is in view`);
    if (from === '.home-docker') {
      const request = page.locator('.site-markdown-content pre').nth(1);
      assert.match(await codeText(request), /^curl -K team\.conf [^\n]+\ndocker compose logs /);
    }
    assert.ok(await page.locator('main h1#_top').isVisible(), `${href} opens a documentation entry`);
  }
}

// Without JavaScript a link to the box with the prompt takes the place of
// the first button, and nothing asks for a press that would do nothing.
async function checkNoScript(page) {
  await page.evaluate(() => getSelection().selectAllChildren(document.getElementById('home-command')));
  await checkCommandByHand(page);
  assert.equal(await page.locator('.home button:visible').count(), 0, 'no copy button without JavaScript');
  const link = page.locator('.home-actions .copy-link');
  assert.ok(await link.isVisible());
  await link.click();
  assert.ok(await page.locator('#home-prompt').isVisible());
  assert.ok(await page.locator('.home-box').evaluate((el) => { const { top, bottom } = el.getBoundingClientRect(); return top >= 0 && bottom <= innerHeight; }), 'the link leads to the prompt');
  assert.equal(await page.locator('.schemes').isVisible(), false, 'no paint to choose without JavaScript');
  assert.deepEqual(await layers(page), FINISHED, 'the first picture is finished without JavaScript');
  await checkPictures(page);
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
  for (const engine of engines) {
    const browser = await engine.launch();
    try {
      for (const route of routes) for (const viewport of patternsFor(engine.name())) {
        const phone = viewport.width === PHONE.width;
        // The page has one palette: the theme of the system changes nothing,
        // which the light one shows once.
        for (const [colorScheme, reducedMotion] of [['light', 'reduce'], ['dark', 'reduce'], ['dark', 'no-preference']]) {
          const copy = engine === chromium;
          const reduced = reducedMotion === 'reduce';
          const context = await browser.newContext({
            viewport, colorScheme, reducedMotion,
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
            await checkCopy(page, engine, !reduced);
            if (reduced) await checkStill(page, asked);
            else assert.deepEqual(asked.filter((url) => MOVING.test(url)), [], 'nothing of the moving part is loaded before the reader goes down');
            await checkPrint(page);
            // Read before the page is left: WebKit reports the prefetches of
            // Astro that a navigation ends as errors.
            assert.deepEqual(errors, [], 'no page exception');
            if (reduced) {
              await page.goto(server.url + route);
              await checkGuide(page, route, copy);
            }
            if (colorScheme === 'light' && reduced) await followLinks(page, route);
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
          } catch (error) {
            await failed(`${engine.name()} ${route} ${width}x${height} ${reducedMotion}, the first act`, page, error);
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
            await checkHeader(page, what);
            await page.evaluate(() => { document.documentElement.style.fontSize = '200%'; });
            await checkHeader(page, `${what} with 200% text`);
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
            const lines = await page.evaluate(() => [...document.querySelectorAll('.home button.button > span')].map((label) => {
              const range = document.createRange(), found = new Map(), walker = document.createTreeWalker(label, NodeFilter.SHOW_TEXT);
              for (let node = walker.nextNode(); node; node = walker.nextNode()) for (const { index, 0: word } of node.data.matchAll(/\S+/g)) {
                range.setStart(node, index);
                range.setEnd(node, index + word.length);
                const [{ bottom }] = range.getClientRects(), line = Math.round(bottom);
                found.set(line, [...found.get(line) ?? [], word]);
              }
              return [...found.values()].map((words) => words.join(' '));
            }));
            assert.equal(lines.length, 2);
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
          await checkLayout(page, phone);
          await checkNoScript(page);
          await page.goto(server.url + route);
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
  }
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
console.log(`check-home-interaction: ${states} ${engines.map((engine) => engine.name()).join('/')} states and ${noScriptStates} without JavaScript; the first screen holds the title, the buttons, the versions and the ruby, on the moving page and on the page of pictures, also at ${WINDOWS.map((size) => size.join('x')).join(', ')}; no word is cut, also with text of twice the size, and in the header nothing lies over anything else; without its photographs the first act keeps the small blurred one or the dark one; shared edges and the height of the page; the lights run once within ${MOTION_END} ms, only in painted layers of the first act, and end in the finished photograph; without motion, JavaScript or WebGL 2 every act has its picture, and nothing of the moving part is loaded; the three copy buttons work with the mouse and the keyboard, at 100% and 200% text and with a refused clipboard, and move nothing; a shell reads the command that a reader selects; six source snippets of the linked guide fit and copy exactly; every link of the page leads to its entry; the development notice shares the edges of the not-found content (${notFound} pattern(s))`);

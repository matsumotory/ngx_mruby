// The way down through the home pages in Chromium (site/DESIGN.md, "The
// pictures of the home page"). It needs a graphics processor: without one the
// page shows pictures only, which check-home-interaction.mjs checks. Then
// this check says that it has looked at nothing and exits with 77, and
// check-ci.sh lists it as skipped.
//
// - Nothing of the moving part is loaded before the reader goes down or
//   presses the engine.
// - The drawn engine takes the place of its photograph without a jump: their
//   edges are at most half a CSS pixel apart, and their light is about the
//   same.
// - A scroll position gives the same picture on the way down, on the way up
//   and after a jump, and two pictures never stay half transparent over each
//   other.
// - Nothing is drawn while nothing changes, under the cover, and in a hidden
//   tab, and the light of every pixel of the second act is a number.
// - Where drawing would not help or stops, the page shows its finished
//   pictures, and the reader stays at the same scene: reduced motion, saved
//   data, a browser that imitates a graphics processor, a lost canvas, a slow
//   engine, a file that does not come, and a window that is too low.
// - The words have the contrast of WCAG 2.2 AA against what is behind them, but
//   for a glint on at most a hundredth of a line, and for a light that flies
//   past while the engine runs.
//
//   node scripts/check-home-3d.mjs [--dist DIR] [--out DIR] [--only WORD]
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright';
import sharp from 'sharp';
import { makePlan } from '../src/home-page/descent/plan.js';
import { CUES } from '../src/home-page/inside/cues.js';
import { serve } from './lib/serve.mjs';
import { contrasts, linesOf } from './lib/text-contrast.mjs';

const site = path.resolve(new URL('..', import.meta.url).pathname), SKIPPED = 77;
const options = { dist: path.join(site, 'dist'), out: path.join(site, 'build-screenshots/home-3d'), only: '' };
for (let i = 2; i < process.argv.length; i += 2) {
  const name = process.argv[i].slice(2), value = process.argv[i + 1];
  assert.ok(value && name in options, 'usage: check-home-3d.mjs [--dist DIR] [--out DIR] [--only WORD]');
  options[name] = name === 'only' ? value : path.resolve(value);
}
const window = (width, height, deviceScaleFactor = 1) => ({ viewport: { width, height }, deviceScaleFactor });
const PC = window(1440, 900), PHONE = window(402, 874, 2), LOW = window(390, 664, 2);
const WINDOWS = { PC, PHONE, LOW, LARGE: window(2560, 1440), TABLET: window(1180, 820, 2), 'TALL TABLET': window(1024, 1366) };
// The greatest distance of the edges in CSS pixels, the least likeness of the
// edges (1: the same) and the greatest mean difference of the light (of 255)
const JOIN = { shift: 0.5, likeness: 0.6, light: 10 };
// Letters of 24px and more need 3, which counts here only while the engine runs.
const CONTRAST = 4.5, LARGE = { size: 24, contrast: 3 };
const SAME = 0.6; // the greatest mean difference of two pictures of one place, of 255
const HALF = 300; // milliseconds in which one picture may lie half transparent over another one

fs.mkdirSync(options.out, { recursive: true });
const server = await serve(options.dist), home = `${server.url}/ja/`;
const browser = await chromium.launch({ args: process.platform === 'darwin' ? ['--use-angle=metal'] : ['--enable-gpu', '--ignore-gpu-blocklist'] });
const plain = await chromium.launch({ args: ['--use-angle=swiftshader', '--enable-unsafe-swiftshader'] });

// ---- The page ----
const MOVING = /\/_astro\/(descent|engine-canvas|inside-canvas|studio)\./;
const draws = (page) => page.evaluate(() => window.draws);
const ruby = ({ width, height }) => [width * 0.63, height * (width > height ? 0.456 : 0.33)];
const press = (page) => page.mouse.click(...ruby(page.viewportSize()));
const choose = (page, scheme) => page.locator(`.schemes input[value="${scheme}"]`).check({ force: true });
const hasDrawn = (page, layer, isDrawn = true) => page.waitForFunction(
  ([name, value]) => document.querySelector(`.${name}-layer`).classList.contains('drawn') === value, [layer, isDrawn], { timeout: 30_000 },
);
/** Resolves when nothing has been drawn for a while. */
async function rests(page) {
  let before = -1;
  for (let i = 0; i < 60; i++) {
    const now = await draws(page);
    if (now === before) return;
    before = now;
    await page.waitForTimeout(400);
  }
  throw new Error('the page does not come to rest');
}
/** Opens the page after its first lights, and counts what is drawn and how long two pictures lie half over each other. */
async function open(context, { prepare, url = home, waits = true } = {}) {
  const page = await context.newPage();
  page.said = [];
  page.asked = [];
  page.on('console', (message) => page.said.push(message.text()));
  page.on('pageerror', (error) => page.said.push(`error: ${error.message}`));
  page.on('request', (request) => page.asked.push(request.url()));
  await page.addInitScript(() => {
    window.draws = 0;
    for (const name of ['drawArrays', 'drawArraysInstanced', 'drawElements', 'drawElementsInstanced']) {
      const own = WebGL2RenderingContext.prototype[name];
      WebGL2RenderingContext.prototype[name] = function (...values) {
        window.draws++;
        return own.apply(this, values);
      };
    }
    // The second act over the photograph, or cut out over the drawn engine, is not half transparent.
    let since = null;
    window.half = 0;
    const look = (now) => {
      const inside = document.querySelector('.inside-layer'), engine = document.querySelector('.engine-layer');
      if (inside && engine) {
        const style = getComputedStyle(inside), opacity = Number(style.opacity);
        const isHalf = style.visibility === 'visible' && opacity > 0.03 && opacity < 0.97 && style.clipPath === 'none' && getComputedStyle(engine).visibility === 'visible';
        since = isHalf ? since ?? now : null;
        if (isHalf) window.half = Math.max(window.half, now - since);
      }
      requestAnimationFrame(look);
    };
    requestAnimationFrame(look);
  });
  await prepare?.(page);
  await page.goto(url);
  await page.evaluate(() => document.fonts.ready);
  if (waits) await page.waitForFunction(() => document.documentElement.dataset.lights === 'done' || !('moving' in document.documentElement.dataset), null, { timeout: 15_000 });
  return page;
}
/**
 * The scroll position of a place: a share of the way in, a time of the second
 * act, or how far the cover has risen
 */
const positionOf = async (page, [part, value]) => {
  const { decide, hand, height, isTall } = await page.evaluate(() => {
    const top = (q) => document.querySelector(q).getBoundingClientRect().top + scrollY;
    return { decide: top('.decide'), hand: top('.hand'), height: innerHeight, isTall: matchMedia('(max-aspect-ratio: 4/5)').matches };
  });
  if (part === 'in') return Math.round(value * decide);
  if (part === 'cover') return Math.round(hand - height + value * height);
  return Math.round(decide + (hand - height - decide) * makePlan(CUES, isTall ? 'tall' : 'wide').shareAt(value));
};
async function goTo(page, place, steps = 1) {
  const from = await page.evaluate(() => scrollY), to = await positionOf(page, place);
  for (let i = 1; i <= steps; i++) {
    await page.evaluate((y) => new Promise((resolve) => {
      scrollTo(0, y);
      requestAnimationFrame(() => requestAnimationFrame(resolve));
    }), from + (to - from) * i / steps);
  }
}
/** Lets the files whose address fits come `time` milliseconds later. */
const comesLate = (page, address, time) => page.route(address, async (route) => {
  await new Promise((resolve) => setTimeout(resolve, time));
  await route.continue().catch(() => {}); // The page may be closed by now.
});
/** Starts the way down, and waits until everything can be drawn. */
async function descend(page) {
  await goTo(page, ['in', 0.05]);
  await hasDrawn(page, 'engine');
  await hasDrawn(page, 'inside');
  await rests(page);
}
const pixels = (png) => sharp(png).removeAlpha().raw().toBuffer();
async function differs(a, b) {
  const [first, second] = await Promise.all([a, b].map(pixels));
  return first.reduce((sum, value, i) => sum + Math.abs(value - second[i]), 0) / first.length;
}

// ---- Two pictures against each other ----
/** The edges around the ruby, which the picture and the drawing both show sharply */
async function edgesOf(png, box) {
  const { data, info: { width, height, channels } } = await sharp(png).removeAlpha().greyscale().extract(box).blur(1.2).raw().toBuffer({ resolveWithObject: true });
  const across = new Float32Array(width * height), down = new Float32Array(width * height);
  const light = (i) => Math.log(4 + data[i * channels]);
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
function shiftOf(a, b, reach = 4) {
  const likeness = new Map();
  const at = (dx, dy) => likeness.get(`${dx} ${dy}`) ?? 0;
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

const notes = [];
async function checkJoin(name, options3d) {
  const context = await browser.newContext(options3d), page = await open(context), ratio = options3d.deviceScaleFactor;
  await page.addStyleTag({ content: '.see, header.header, .sidebar { visibility: hidden !important }' });
  await press(page);
  await hasDrawn(page, 'engine');
  await hasDrawn(page, 'engine', false);
  await page.waitForTimeout(900);
  const picture = await page.screenshot({ path: path.join(options.out, `${name}-picture.png`) });
  // The canvas keeps the last frame, the engine at rest.
  await page.addStyleTag({ content: '.engine-layer canvas { opacity: 1 !important; transition: none !important }' });
  const drawing = await page.screenshot({ path: path.join(options.out, `${name}-drawing.png`) });
  const { width } = options3d.viewport, box = await page.evaluate(() => {
    const { left, top, width: wide, height } = document.querySelector('.photo').getBoundingClientRect();
    const isWide = wide > height, isLow = 'low' in document.documentElement.dataset;
    const [x, y] = isLow ? [768.2 / 1200, 410.4 / 900] : isWide ? [1214.2 / 1920, 410.4 / 900] : [263.2 / 402, 345.8 / 940];
    return [left + x * wide, top + y * height];
  });
  const half = Math.min(width - box[0], width / 4, 150);
  const around = { left: Math.round((box[0] - half) * ratio), top: Math.round((box[1] - half) * ratio), width: Math.round(2 * half * ratio), height: Math.round(2 * half * ratio) };
  const shift = shiftOf(await edgesOf(picture, around), await edgesOf(drawing, around)), far = Math.hypot(shift.x, shift.y) / ratio;
  const light = await differs(picture, drawing);
  assert.ok(far <= JOIN.shift, `${name}: the engine is ${far.toFixed(2)} px beside its photograph, over ${JOIN.shift}`);
  assert.ok(shift.likeness >= JOIN.likeness, `${name}: the edges of the engine are ${shift.likeness.toFixed(2)} like those of its photograph, under ${JOIN.likeness}`);
  assert.ok(light <= JOIN.light, `${name}: the light differs by ${light.toFixed(1)} of 255, over ${JOIN.light}`);
  notes.push(`${name} ${far.toFixed(2)} px apart, light ${light.toFixed(1)}`);
  await context.close();
}

// ---- The way down and up ----
const PLACES = [['in', 0.3], ['in', 0.62], ['in', 0.86], ['p', 0.2], ['p', 0.5], ['p', 0.6], ['p', 0.94], ['cover', 0.5], ['cover', 1]];
async function checkWay(name, options3d) {
  const context = await browser.newContext(options3d), page = await open(context), down = [];
  await page.mouse.move(options3d.viewport.width / 2, options3d.viewport.height / 2);
  await descend(page);
  for (const place of PLACES) {
    await goTo(page, place, 6);
    await rests(page);
    const before = await draws(page);
    await page.waitForTimeout(700);
    assert.equal(await draws(page), before, `${name}: something is drawn at rest at ${place.join(' ')}`);
    down.push(await page.screenshot({ path: path.join(options.out, `${name}-${place.join('-')}.png`) }));
  }
  let most = 0;
  const compare = async (png, i, way) => {
    const far = await differs(png, down[i]);
    if (far > SAME) fs.writeFileSync(path.join(options.out, `${name}-${PLACES[i].join('-')}-${way}.png`), png);
    assert.ok(far <= SAME, `${name}: ${PLACES[i].join(' ')} is another picture on the way ${way} (${far.toFixed(2)} of 255, over ${SAME})`);
    most = Math.max(most, far);
  };
  for (const [i, place] of [...PLACES.entries()].reverse()) {
    await goTo(page, place, 6);
    await rests(page);
    await compare(await page.screenshot(), i, 'up');
  }
  // From the top in one jump, on a page that has loaded nothing yet
  for (const i of [2, 4, 7]) {
    const fresh = await open(context);
    await fresh.mouse.move(options3d.viewport.width / 2, options3d.viewport.height / 2);
    await goTo(fresh, PLACES[i]);
    await hasDrawn(fresh, 'inside');
    await rests(fresh);
    // The length of the page is known now. Before, the styles had it.
    await goTo(fresh, PLACES[i]);
    await rests(fresh);
    await compare(await fresh.screenshot(), i, 'by a jump');
    const half = await fresh.evaluate(() => window.half);
    assert.ok(half <= HALF, `${name}: two pictures lie half over each other for ${half.toFixed(0)} ms after a jump to ${PLACES[i].join(' ')}`);
    await fresh.close();
  }
  notes.push(`${name} the same way down, up and by a jump (${most.toFixed(2)})`);
  await context.close();
}

// ---- The words over what is behind them ----
/** The least contrast of the words of the first two acts and of the header, where they are shown whole */
async function checkWords(name, options3d) {
  const context = await browser.newContext(options3d), page = await open(context), ratio = options3d.deviceScaleFactor;
  await page.mouse.move(options3d.viewport.width / 2, options3d.viewport.height / 2);
  let least = [Infinity];
  /** The contrast of every line that is shown now */
  const look = async () => {
    // The line of Ruby that waits for its decision has two thirds of its light.
    const lines = await page.evaluate(linesOf, { parts: '.see-words, .scene, header.header', least: 0.6 });
    // The words go, and what is behind them stays: the glass of a tube is a part of the picture.
    const hidden = await page.addStyleTag({ content: `
      .see-words :not(.behind), .scene *, header.header *, .halt { visibility: hidden !important }
      .tube, .tube [data-paint], .chips a { visibility: visible !important; color: transparent !important }
    ` });
    const png = await page.screenshot();
    await hidden.evaluate((element) => element.remove());
    return contrasts(png, lines, ratio);
  };
  const judge = async (measured, place, isRunning = false) => {
    for (const { text, size, contrast } of measured) {
      const limit = isRunning && size >= LARGE.size ? LARGE.contrast : CONTRAST;
      if (contrast < limit) fs.writeFileSync(path.join(options.out, `${name}-words.png`), await page.screenshot());
      assert.ok(contrast >= limit, `${name}, ${place}: "${text}" has a contrast of ${contrast.toFixed(2)} with what is behind it, under ${limit}`);
      if (!isRunning && contrast < least[0]) least = [contrast, text, place];
    }
    return measured.length;
  };
  assert.ok(await judge(await look(), 'the top') >= 8, 'the words of the first act are measured');
  await press(page);
  await hasDrawn(page, 'engine');
  const frames = [];
  for (let i = 0; i < 6; i++) {
    frames.push(await look());
    await page.waitForTimeout(150);
  }
  // Of each line, the frame in which a light flies past it does not count.
  await judge(frames[0].map((_, i) => frames.map((lines) => lines[i]).sort((a, b) => a.contrast - b.contrast)[1]), 'a run of the engine', true);
  await descend(page);
  for (const place of [['in', 0.2], ['in', 0.4], ['in', 0.7], ['in', 0.9], ...[0.05, 0.12, 0.2, 0.3, 0.42, 0.5, 0.6, 0.72, 0.82, 0.88, 0.94, 0.99].map((p) => ['p', p]), ['cover', 0.3]]) {
    await goTo(page, place, 2);
    await page.waitForTimeout(250);
    const measured = await judge(await look(), place.join(' '));
    if (place[0] === 'p' && [0.2, 0.6, 0.94].includes(place[1])) assert.ok(measured >= 5, `the words of the scene at ${place[1]} are measured`);
  }
  notes.push(`${name} contrast ${least[0].toFixed(1)}`);
  await context.close();
}

// ---- The light of every pixel ----
/**
 * A formula of a shader that gives no number leaves a black dot, and which
 * pixels get one depends on the processor. The second act is drawn from its
 * sources, with a shader that marks them.
 */
async function checkNumbers() {
  const root = path.join(site, 'src/home-page'), sources = await serve(root), page = await browser.newPage();
  const shaders = fs.readFileSync(path.join(root, 'inside/shaders.js'), 'utf8'), last = '  pixel = vec4(tone(light * uExposure';
  assert.equal(shaders.split(last).length, 2, 'the last line of the shader of the set');
  const marked = shaders.replace(last, `  if (any(equal(floatBitsToUint(light) & 0x7f800000u, uvec3(0x7f800000u)))) {\n    pixel = vec4(1.0, 0.0, 1.0, 1.0);\n    return;\n  }\n${last}`);
  try {
    await page.route(`${sources.url}/`, (route) => route.fulfill({ contentType: 'text/html', body: '' }));
    await page.route('**/inside/shaders.js', (route) => route.fulfill({ contentType: 'text/javascript', body: marked }));
    await page.goto(sources.url);
    const lost = await page.evaluate(async (hold) => {
      const { loadInside } = await import('/inside/stage.js'), found = [];
      for (const [layout, width, height] of [['wide', 1920, 1200], ['tall', 804, 1748]]) {
        const canvas = () => Object.assign(document.createElement('canvas'), { width, height });
        const drawn = canvas(), stage = await loadInside(drawn), context = canvas().getContext('2d', { willReadFrequently: true });
        for (const p of [0, 0.1, 0.3, 0.4, 0.5, 0.7, 0.8, 1, ...hold]) {
          stage.draw({ p, layout });
          context.drawImage(drawn, 0, 0);
          const { data } = context.getImageData(0, 0, width, height);
          let count = 0;
          for (let i = 0; i < data.length; i += 4) if (data[i] > 150 && data[i + 1] < 60 && data[i + 2] > 150) count++;
          if (count) found.push(`${count} in the ${layout} picture at p ${p.toFixed(2)}`);
        }
        stage.dispose();
      }
      return found;
    }, CUES.hold);
    assert.deepEqual(lost, [], 'pixels of the second act without a number for their light');
  } finally {
    await page.close();
    await sources.close();
  }
  notes.push('every pixel of the second act has a number');
}

// ---- What a reader does, and what can fail ----
const quiet = async (page, what) => {
  await rests(page);
  const before = await draws(page);
  await page.waitForTimeout(1200);
  assert.equal(await draws(page), before, `the page draws ${what}`);
};
const PHOTOGRAPH = '.photo .lit > picture:not(.patch) img';
const photograph = (page) => page.evaluate((q) => {
  const images = [...document.querySelectorAll(q)];
  return images.map((image) => /see-\w+-(\w+)-/.exec(image.currentSrc)?.[1]).join();
}, PHOTOGRAPH);
/** The photograph of this paint is there, and the engine has gone back. */
const showsPhotograph = (page, scheme) => page.waitForFunction(([q, name]) => {
  const images = [...document.querySelectorAll(q)];
  return !document.querySelector('.engine-layer').classList.contains('drawn') && images.length === 1 && images[0].currentSrc.includes(`-${name}-`) && images[0].complete;
}, [PHOTOGRAPH, scheme], { timeout: 30_000 });
/** The page of pictures, without anything drawn, whatever the reader does */
async function showsPictures(page, reason) {
  await page.waitForFunction(() => !('moving' in document.documentElement.dataset), null, { timeout: 30_000 });
  assert.ok(page.said.some((line) => line.includes(reason)), `the page does not say "${reason}", but: ${page.said.join(' / ')}`);
  const styled = await page.evaluate(() => [...document.querySelectorAll('.scene, .see-words, .ruby, .engine-layer, .inside-layer, header.header')].filter((e) => e.getAttribute('style')).map((e) => e.className));
  assert.deepEqual(styled, [], 'the moving page leaves no styles behind');
  for (const act of await page.locator('.see, .scene, .hand').all()) {
    await act.scrollIntoViewIfNeeded();
    const name = await act.getAttribute('class');
    if (name !== 'see') await act.locator('.scene-still img, .cover .complete img').first().evaluate((image) => image.decode());
    assert.ok(await act.locator('h1, h2').first().isVisible(), `${name} has its words`);
  }
  await quiet(page, 'on a page of pictures');
}
const sceneNow = (page) => page.evaluate(() => {
  if ('moving' in document.documentElement.dataset) return [...document.querySelectorAll('.scene')].findIndex((scene) => scene.classList.contains('now'));
  return [...document.querySelectorAll('.scene')].findIndex((scene) => {
    const { top, bottom } = scene.getBoundingClientRect();
    return top <= innerHeight / 2 && bottom > innerHeight / 2;
  });
});
const CASES = {
  async 'nothing of the moving part is loaded at the top'(context) {
    const page = await open(context);
    await page.waitForTimeout(1500);
    await choose(page, 'candy');
    await showsPhotograph(page, 'candy');
    assert.deepEqual(page.asked.filter((url) => MOVING.test(url)), []);
    assert.equal(await draws(page), 0);
    await goTo(page, ['in', 0.1]);
    await hasDrawn(page, 'engine');
    assert.equal(page.asked.filter((url) => MOVING.test(url)).length, 4, 'the four files of the moving part');
  },
  async 'a press runs the engine once, and its photograph comes back'(context) {
    const page = await open(context);
    await press(page);
    await hasDrawn(page, 'engine');
    await showsPhotograph(page, 'midnight');
    assert.ok(await draws(page) > 100);
    await quiet(page, 'at the top');
  },
  async 'paints at the top, on the way, and back'(context) {
    const page = await open(context);
    await choose(page, 'gunmetal');
    await showsPhotograph(page, 'gunmetal');
    await descend(page);
    await choose(page, 'candy');
    await page.waitForTimeout(400);
    await choose(page, 'midnight');
    await choose(page, 'candy');
    await rests(page);
    await goTo(page, ['p', 0.2], 4);
    await rests(page);
    await goTo(page, ['in', 0], 4);
    await showsPhotograph(page, 'candy');
    await quiet(page, 'at the top');
  },
  async 'down in the middle of the lights after the load'(context) {
    const page = await open(context, { waits: false });
    await page.waitForFunction(() => document.documentElement.dataset.lights === 'on');
    await goTo(page, ['p', 0.2]);
    await hasDrawn(page, 'inside');
    await rests(page);
    // The page can be at rest before the ruby has calmed down.
    await page.waitForFunction(() => document.documentElement.dataset.lights === 'done', null, { timeout: 5000 });
    assert.ok(await page.evaluate(() => window.half) <= HALF);
    await goTo(page, ['in', 0]);
    await showsPhotograph(page, 'midnight');
  },
  async 'to the end of the page and back with the keyboard'(context) {
    const page = await open(context);
    await page.keyboard.press('End');
    await hasDrawn(page, 'engine');
    await rests(page);
    assert.ok(await page.evaluate(() => Math.abs(document.documentElement.scrollHeight - innerHeight - scrollY)) <= 2, 'the end of the page');
    await quiet(page, 'under the cover');
    await page.keyboard.press('Home');
    await showsPhotograph(page, 'midnight');
  },
  async 'a link to the plate with the asks'(context) {
    const page = await open(context, { url: `${home}#agent`, waits: false });
    await hasDrawn(page, 'inside');
    await rests(page);
    const top = await page.evaluate(() => document.querySelector('#agent').getBoundingClientRect().top);
    assert.ok(top > 0 && top < 400, `the plate is at ${top.toFixed(0)} px`);
  },
  async 'the keyboard goes from the top to the first scene'(context) {
    const page = await open(context);
    const isThere = () => page.evaluate(() => !!document.activeElement.closest('.scene-route'));
    for (let i = 0; i < 30 && !await isThere(); i++) await page.keyboard.press('Tab');
    assert.ok(await isThere(), 'the Tab key reaches the ask of the first scene');
    await hasDrawn(page, 'inside');
    await rests(page);
    assert.equal(await sceneNow(page), 0, 'the scene of the focused ask is shown');
    const { top, bottom } = await page.evaluate(() => { const { top, bottom } = document.activeElement.getBoundingClientRect(); return { top, bottom }; });
    assert.ok(top > 0 && bottom < PC.viewport.height, `the focused ask is at ${top.toFixed(0)} px`);
  },
  async 'the keyboard goes through the scenes'(context) {
    const page = await open(context);
    await descend(page);
    await page.keyboard.press('Tab');
    for (const scene of [0, 1, 2]) {
      for (let i = 0; i < 20 && !await page.evaluate((k) => document.querySelectorAll('.scene')[k].contains(document.activeElement), scene); i++) await page.keyboard.press('Tab');
      await rests(page);
      assert.equal(await sceneNow(page), scene, 'the scene of the focused ask is shown');
    }
    await goTo(page, ['cover', 1]);
    await rests(page);
    await page.locator('header.header a').first().focus();
    assert.equal(await page.evaluate(() => getComputedStyle(document.querySelector('header.header')).opacity), '1', 'the focused header stands before the cover');
  },
  async 'the keyboard goes back from the cover to the last scene'(context) {
    const page = await open(context);
    await descend(page);
    for (const isStopped of [false, true]) {
      if (isStopped) await page.evaluate(() => document.querySelector('.halt').click());
      await goTo(page, ['cover', 1]);
      await rests(page);
      await page.evaluate(() => document.querySelector('#agent').focus({ preventScroll: true }));
      await page.keyboard.press('Shift+Tab');
      await rests(page);
      const [name, isSeen] = await page.evaluate(() => {
        const element = document.activeElement, { left, top, width, height } = element.getBoundingClientRect();
        return [element.dataset.ask, element.contains(document.elementFromPoint(left + width / 2, top + height / 2))];
      });
      assert.equal(name, 'tools', 'the ask of the last scene has the focus');
      assert.ok(isSeen, `the focused ask is seen, not covered${isStopped ? ', also when the motion is stopped' : ''}`);
      assert.equal(await sceneNow(page), 2, 'its scene is shown');
    }
  },
  async 'the motion is stopped'(context) {
    const page = await open(context);
    await descend(page);
    await goTo(page, ['p', 0.5], 4);
    await page.locator('.halt').click();
    await rests(page);
    assert.equal(await sceneNow(page), 1, 'the reader stays at the scene');
    const seen = new Set();
    for (let i = 0; i <= 12; i++) {
      await page.evaluate((k) => scrollTo(0, k), (await positionOf(page, ['cover', 0])) * i / 12);
      await page.waitForTimeout(300);
      const pictures = await page.evaluate(() => ['.engine-layer', '.inside-layer'].filter((q) => getComputedStyle(document.querySelector(q)).visibility !== 'hidden').join());
      seen.add(`${pictures} ${await sceneNow(page)}`);
    }
    assert.deepEqual([...seen], ['.engine-layer -1', '.inside-layer 0', '.inside-layer 1', '.inside-layer 2'], 'one whole picture after the other');
    await page.locator('.halt').click();
    await goTo(page, ['p', 0.2], 2);
    await rests(page);
    assert.equal(await sceneNow(page), 0);
  },
  async 'reduced motion from the middle on'(context) {
    const page = await open(context);
    await descend(page);
    await goTo(page, ['p', 0.6], 4);
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await rests(page);
    assert.ok(await page.evaluate(() => 'still' in document.documentElement.dataset));
    assert.equal(await sceneNow(page), 1);
  },
  async 'a hidden tab'(context) {
    const page = await open(context);
    await press(page);
    await hasDrawn(page, 'engine');
    await page.evaluate(() => {
      Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
      document.dispatchEvent(new Event('visibilitychange'));
    });
    await page.waitForTimeout(200);
    const before = await draws(page);
    await page.waitForTimeout(1000);
    assert.equal(await draws(page), before, 'the engine is drawn in a hidden tab');
  },
  async 'another window on the way, and one that is too low'(context) {
    const page = await open(context);
    await descend(page);
    await goTo(page, ['p', 0.6], 4);
    for (const [width, height] of [[402, 874], [1024, 1366], [1200, 800]]) {
      await page.setViewportSize({ width, height });
      await rests(page);
      assert.equal(await sceneNow(page), 1, `the reader stays at the scene at ${width}x${height}`);
    }
    await page.setViewportSize({ width: 844, height: 390 });
    await page.waitForFunction(() => !('moving' in document.documentElement.dataset));
    assert.equal(await sceneNow(page), 1, 'the reader stays at the scene on a page of pictures');
    await page.setViewportSize({ width: 390, height: 844 });
    await page.waitForFunction(() => 'moving' in document.documentElement.dataset);
    await rests(page);
    assert.equal(await sceneNow(page), 1, 'the reader stays at the scene of the moving page');
  },
  async 'a phone that was on its side'(context) {
    await context.close();
    const other = await browser.newContext(window(844, 390)), page = await open(other);
    assert.ok(!await page.evaluate(() => 'moving' in document.documentElement.dataset));
    await page.locator('.scene').nth(1).scrollIntoViewIfNeeded();
    await page.evaluate(() => document.querySelectorAll('.scene')[1].scrollIntoView({ block: 'center' }));
    await page.waitForTimeout(200);
    await page.setViewportSize({ width: 390, height: 844 });
    await hasDrawn(page, 'inside');
    await rests(page);
    assert.equal(await sceneNow(page), 1, 'the reader stays at the scene');
    await other.close();
  },
  async 'the browser takes the canvas of the engine away'(context) {
    const page = await open(context);
    await descend(page);
    await page.evaluate(() => document.querySelector('.engine-layer canvas').getContext('webgl2').getExtension('WEBGL_lose_context').loseContext());
    await hasDrawn(page, 'engine', false);
    await goTo(page, ['in', 0.5], 3);
    assert.equal(await page.evaluate(() => getComputedStyle(document.querySelector('.photo')).visibility), 'visible', 'the photograph is there again');
    await goTo(page, ['p', 0.2], 3);
    await rests(page);
    assert.equal(await sceneNow(page), 0);
  },
  async 'the browser takes the canvas of the second act away'(context) {
    const page = await open(context);
    await descend(page);
    await goTo(page, ['p', 0.2], 3);
    await page.evaluate(() => document.querySelector('.inside-layer canvas').getContext('webgl2').getExtension('WEBGL_lose_context').loseContext());
    await page.waitForFunction(() => document.querySelector('.board.shown[data-scene="0"]'));
    await goTo(page, ['p', 0.6], 3);
    await page.waitForFunction(() => document.querySelector('.board.shown[data-scene="1"]'));
  },
  async 'a reader who saves data'(context) {
    const page = await open(context, { prepare: (tab) => tab.addInitScript(() => Object.defineProperty(Navigator.prototype, 'connection', { configurable: true, get: () => ({ saveData: true }) })) });
    await showsPictures(page, 'the reader saves data');
    assert.deepEqual(page.asked.filter((url) => MOVING.test(url)), []);
  },
  async 'an engine that is drawn too slowly'(context) {
    const page = await open(context, { prepare: (tab) => tab.addInitScript(() => { WebGL2RenderingContext.prototype.getSyncParameter = () => 0; }) });
    await goTo(page, ['p', 0.5]);
    await showsPictures(page, 'more than two seconds');
  },
  async 'the moving part does not come'(context) {
    const page = await open(context, { prepare: (tab) => tab.route(/\/descent\./, (route) => route.abort()) });
    await goTo(page, ['p', 0.5]);
    await showsPictures(page, 'the moving part does not work here');
  },
  async 'a face of the engine does not come'(context) {
    const page = await open(context, { prepare: (tab) => tab.route(/barlow-condensed-600/, (route) => route.abort()) });
    await descend(page);
    await goTo(page, ['p', 0.2], 3);
    await rests(page);
    assert.equal(await sceneNow(page), 0);
    assert.deepEqual(page.said.filter((line) => line.startsWith('error:')), []);
  },
  async 'the drawn engine does not come'(context) {
    const page = await open(context, { prepare: (tab) => tab.route(/\/engine-canvas\./, (route) => route.abort()) });
    await goTo(page, ['p', 0.2], 3);
    await hasDrawn(page, 'inside');
    await rests(page);
    assert.equal(await sceneNow(page), 0);
    await goTo(page, ['in', 0], 3);
    await showsPhotograph(page, 'midnight');
    assert.deepEqual(page.said.filter((line) => line.startsWith('error:')), []);
  },
  async 'the drawn second act does not come'(context) {
    const page = await open(context, { prepare: (tab) => tab.route(/\/inside-canvas\./, (route) => route.abort()) });
    await goTo(page, ['p', 0.2], 3);
    await page.waitForFunction(() => document.querySelector('.board.shown[data-scene="0"]'));
    assert.deepEqual(page.said.filter((line) => line.startsWith('error:')), []);
  },
  async 'a phone that is turned on its side and back while the moving part is loaded'(context) {
    await context.close();
    for (const slow of [/\/engine-canvas\./, /\/inside-canvas\./]) {
      const other = await browser.newContext(window(390, 844));
      const page = await open(other, { prepare: (tab) => comesLate(tab, slow, 1500) });
      const isAsked = page.waitForRequest(slow);
      await goTo(page, ['p', 0.2], 3);
      await isAsked;
      await page.setViewportSize({ width: 844, height: 390 });
      await page.waitForFunction(() => !('moving' in document.documentElement.dataset));
      await page.waitForTimeout(2500);
      await page.setViewportSize({ width: 390, height: 844 });
      await hasDrawn(page, 'inside');
      await rests(page);
      assert.equal(await sceneNow(page), 0, 'the reader stays at the scene');
      await goTo(page, ['in', 0.3], 3);
      await hasDrawn(page, 'engine');
      await other.close();
    }
  },
  async 'a window that is turned before the program of the way down is there'(context) {
    await context.close();
    const HIGH = [390, 844], ASIDE = [844, 390];
    for (const [from, ...turns] of [[HIGH, ASIDE], [HIGH, ASIDE, HIGH], [HIGH, ASIDE, HIGH, ASIDE], [[1440, 900], [1440, 420]], [ASIDE, HIGH], [ASIDE, HIGH, ASIDE]]) {
      const other = await browser.newContext(window(...from)), way = [from, ...turns].map((size) => size.join('x')).join(', ');
      const page = await open(other, { prepare: (tab) => comesLate(tab, /\/descent\./, 1500) });
      if (from === ASIDE) await page.evaluate(() => document.querySelectorAll('.scene')[1].scrollIntoView({ block: 'center' }));
      else await goTo(page, ['p', 0.6], 3);
      await page.waitForTimeout(150);
      for (const [width, height] of turns) {
        await page.setViewportSize({ width, height });
        await page.waitForTimeout(250);
      }
      assert.ok(!page.said.some((line) => line.startsWith('error:')), page.said.join(' / '));
      await page.waitForTimeout(2000);
      const isHigh = turns.at(-1)[1] > 560;
      assert.equal(await page.evaluate(() => 'moving' in document.documentElement.dataset), isHigh, `${way}: the page has the layout of its last window`);
      if (isHigh) await hasDrawn(page, 'inside');
      await rests(page);
      assert.equal(await sceneNow(page), 1, `${way}: the reader stays at the scene`);
      await other.close();
    }
  },
  async 'the drawn second act comes late'(context) {
    const page = await open(context, { prepare: (tab) => comesLate(tab, /\/inside-canvas\./, 3000) });
    const pictures = () => page.evaluate(() => [...document.querySelectorAll('.board.shown')].map(({ dataset }) => dataset.scene).join());
    await goTo(page, ['p', 0.2], 3);
    await page.waitForTimeout(150);
    assert.equal(await pictures(), '', 'the finished picture waits for a moment');
    await page.waitForFunction(() => document.querySelector('.board.shown[data-scene="0"]'), null, { timeout: 1500 });
    await goTo(page, ['p', 0.6], 3);
    await page.waitForFunction(() => document.querySelector('.board.shown[data-scene="1"]'), null, { timeout: 1000 });
    await page.waitForTimeout(400);
    await page.screenshot({ path: path.join(options.out, 'waiting.png') });
    await hasDrawn(page, 'inside');
    const [canvas, board] = await page.evaluate(() => ['canvas', '.board.shown'].map((q) => [...document.querySelector('.inside-layer').children].indexOf(document.querySelector(`.inside-layer > ${q}`))));
    assert.ok(board >= 0 && board < canvas, 'the act comes over the whole picture');
    await rests(page);
    await page.waitForTimeout(800);
    assert.equal(await pictures(), '', 'the picture goes when the act is there');
    assert.ok(await page.evaluate(() => window.half) <= HALF);
    const late = await page.screenshot(), fresh = await open(context);
    await descend(fresh);
    await goTo(fresh, ['p', 0.6]);
    await rests(fresh);
    const far = await differs(late, await fresh.screenshot());
    assert.ok(far <= SAME, `the act that comes late is another one (${far.toFixed(2)} of 255, over ${SAME})`);
    assert.equal(fresh.asked.filter((url) => /decide-/.test(url)).length, 0, 'where the act comes in time, no finished picture is loaded');
  },
  async 'an ask in the middle of the way'(context) {
    const page = await open(context);
    await descend(page);
    await goTo(page, ['p', 0.6], 4);
    await rests(page);
    const before = await page.evaluate(() => scrollY), isOpen = (value) => page.waitForFunction((want) => document.querySelector('#site__sidebar').matches(':popover-open') === want, value);
    await page.locator('.scene-budget .tube').click();
    await isOpen(true);
    assert.ok(await page.locator('#menu-budget-text').isVisible(), 'the menu has the ask of the scene');
    await quiet(page, 'under the menu');
    await page.keyboard.press('Escape');
    await isOpen(false);
    await rests(page);
    assert.deepEqual([await sceneNow(page), await page.evaluate(() => scrollY)], [1, before], 'the reader is at the same scene again');
  },
  async 'the asks at the end of the way'(context) {
    await context.close();
    for (const own of [PC, PHONE]) {
      const other = await browser.newContext({ ...own, permissions: ['clipboard-read', 'clipboard-write'] }), page = await open(other);
      await goTo(page, ['cover', 1], 8);
      await hasDrawn(page, 'inside');
      await rests(page);
      for (const ask of ['install', 'docker']) {
        const copy = `[data-copy="ask-${ask}-text"]`, button = page.locator(copy), summary = page.locator(`#agent .ask:has(${copy}) summary`);
        await summary.scrollIntoViewIfNeeded();
        await rests(page);
        const top = () => summary.evaluate((element) => element.getBoundingClientRect().top), before = await top();
        await summary.click();
        await rests(page);
        assert.ok(Math.abs(await top() - before) <= 1, `the row ${ask} stays where it was pressed`);
        await button.scrollIntoViewIfNeeded();
        await rests(page);
        const at = await page.evaluate(() => scrollY);
        await button.click();
        await page.waitForFunction((element) => element.dataset.state === 'done', await button.elementHandle());
        await rests(page);
        assert.equal(await page.evaluate(() => scrollY), at, 'a copy moves nothing');
        assert.equal(await page.evaluate(() => navigator.clipboard.readText()), await page.locator(`#ask-${ask}-text`).textContent());
      }
      await quiet(page, 'under the cover');
      await other.close();
    }
  },
  async 'a page that is printed in the middle of the way'(context) {
    const page = await open(context);
    await descend(page);
    await goTo(page, ['p', 0.5], 4);
    await page.emulateMedia({ media: 'print' });
    const lost = await page.evaluate(() => {
      const isSeen = (element) => element.checkVisibility({ opacityProperty: true, visibilityProperty: true }) && getComputedStyle(element).color === 'rgb(0, 0, 0)';
      return ['.home h1', '.scene h2', '.ruby > span', '#agent h2', '#ask-docs-text'].filter((q) => ![...document.querySelectorAll(q)].every(isSeen));
    });
    assert.deepEqual(lost, [], 'a printed page has all of its words, dark on white');
    assert.equal(await page.locator(':is(.home, .data-plate) [data-paint]:visible').count(), 0);
  },
  async 'the photograph of a paint does not come'(context) {
    const page = await open(context, { prepare: (tab) => tab.route(/see-\w+-candy/, (route) => route.abort()) });
    await choose(page, 'candy');
    await page.waitForTimeout(800);
    assert.equal(await photograph(page), 'midnight', 'the old photograph stays');
    await descend(page);
    await goTo(page, ['in', 0]);
    await page.waitForTimeout(2500);
    assert.ok(await page.evaluate(() => document.querySelector('.engine-layer').classList.contains('drawn')), 'the engine in the new paint stays');
  },
};

try {
  // Its name stays out of what this check says: the lines are quoted in pull requests.
  const page = await browser.newPage();
  const renderer = await page.evaluate(() => {
    const gl = document.createElement('canvas').getContext('webgl2', { failIfMajorPerformanceCaveat: true });
    return gl && gl.getParameter(gl.getExtension('WEBGL_debug_renderer_info')?.UNMASKED_RENDERER_WEBGL ?? gl.RENDERER);
  });
  await page.close();
  if (!renderer || /swiftshader|llvmpipe|software/i.test(renderer)) {
    console.log(`check-home-3d: SKIPPED, nothing was looked at: ${renderer ? 'no graphics processor' : 'no WebGL 2'}`);
    process.exitCode = SKIPPED;
  } else {
    const isAsked = (what) => what.includes(options.only);
    for (const [name, own] of Object.entries(WINDOWS)) if (isAsked(`join ${name}`)) await checkJoin(name, own);
    for (const [name, own] of Object.entries({ PC, PHONE })) if (isAsked(`way ${name}`)) await checkWay(name, own);
    // A phone with the bars of its browser is lower, and its words stand higher on the engine.
    for (const [name, own] of Object.entries({ PC, PHONE, 'PHONE 402x664': window(402, 664, 2), LOW, 'TALL TABLET': WINDOWS['TALL TABLET'] })) if (isAsked(`words ${name}`)) await checkWords(name, own);
    if (isAsked('numbers')) await checkNumbers();
    let cases = 0;
    for (const [name, run] of Object.entries(CASES)) {
      if (!isAsked(name)) continue;
      const context = await browser.newContext(PC);
      await run(context).catch((error) => { throw new Error(`${name}: ${error.message}`); });
      await context.close();
      cases++;
    }
    if (isAsked('imitated')) {
      const context = await plain.newContext(PC);
      await showsPictures(await open(context), 'the processor imitates a graphics processor');
      await context.close();
      cases++;
    }
    console.log(`check-home-3d: ok on a graphics processor; ${notes.join(', ')}; ${cases} cases of what a reader does and what can fail end in the right picture, and nothing is drawn at rest${options.only ? ` (only "${options.only}")` : ''}`);
  }
} finally {
  await browser.close();
  await plain.close();
  await server.close();
}

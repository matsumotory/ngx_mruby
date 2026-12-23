// The home pages in the browsers (site/DESIGN.md, "The home page"): the
// place of the pictures and of the words, the motion, and the copy buttons.
// Then the way into the guides, and the not-found page.
//
// The motion is checked against "The pictures of the home page": what a
// clock moves is in the first picture, runs once and ends within five
// seconds in the picture that the HTML holds; everything else follows the
// scroll position; reduced motion, print and a page without JavaScript show
// the finished pictures.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { chromium, webkit } from 'playwright';
import { serve } from './lib/serve.mjs';
import { PHONE, patternsFor } from './lib/patterns.mjs';
import { examples } from './lib/proxy-examples.mjs';

const site = path.resolve(new URL('..', import.meta.url).pathname);
const server = await serve(path.join(site, 'dist'));
const routes = ['/', '/ja/'];
const COMMAND = 'git clone --branch next https://github.com/matsumotory/ngx_mruby.git && cd ngx_mruby/examples/agent-proxy && docker compose up --build --wait';
// The command as a reader who copies it by hand gets it, with its line breaks
const COMMAND_BY_HAND = COMMAND.replaceAll('&& ', '&&\n');
// site/DESIGN.md, "The home page": the longest page, and the least share of
// the first screen and of the page that the pictures take
const HEIGHT = { pc: 2900, phone: 3300 };
const SHARE = { first: 0.5, page: 0.4 };
const MOTION_END = 5000;
// The words of the pictures, and nothing else, are measured at these widths
// as well: a small phone, a phone, and a tablet in both directions.
const WIDTHS = [320, 375, 768, 1024];
// The end of the page in windows from the highest one with motion
// (src/home-page/motion.css) to very high ones
const TALL = [[1440, 1350], [2560, 1350], [1200, 1920], [2560, 1440], [3840, 2000]];

// The sections of the configuration examples that the first two scenes open
const SECTIONS = {
  '/': ['1-route-by-model-name', '3-charge-usage-to-the-key'],
  '/ja/': ['1-モデル名で転送先を選ぶ', '3-使用量をキーに加算する'],
};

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

function checkWords(words, width) {
  assert.ok(words.length >= 15, 'the words of the pictures are measured');
  for (const [word, size, { left, right, top, bottom }, frame] of words) {
    assert.ok(size >= 13.95, `"${word}" in a picture is ${size.toFixed(1)} px at ${width} px, under 14`);
    assert.ok(left >= 0 && right <= width, `"${word}" in a picture is cut at the edge of the screen at ${width} px`);
    if (frame) assert.ok(left >= frame.left && right <= frame.right && top >= frame.top && bottom <= frame.bottom, `"${word}" stands outside its plate, tag or circle at ${width} px (${left.toFixed(0)} to ${right.toFixed(0)} of ${frame.left.toFixed(0)} to ${frame.right.toFixed(0)})`);
  }
}

async function measure(page) {
  return page.evaluate(() => {
    const box = (el) => { const { left, right, top, bottom, width, height } = el.getBoundingClientRect(); return { left, right, top: top + scrollY, bottom: bottom + scrollY, width, height }; };
    const shown = (q) => [...document.querySelectorAll(q)].filter((el) => el.checkVisibility() && el.getClientRects().length);
    const one = (q) => box(shown(q)[0]);
    return {
      viewport: { width: innerWidth, height: innerHeight, client: document.documentElement.clientWidth },
      scroll: document.documentElement.scrollWidth,
      height: document.documentElement.scrollHeight,
      header: one('.site-header'), footer: one('.footer-inner'), band: one('.version-band > div'), bandBottom: one('.version-band').bottom,
      title: one('.home h1 .phrase'), primary: one('.home-actions .button'), first: one('.art.first'),
      left: ['.home h1 .phrase', '.home-actions .button', '.scene h2 .phrase', '.home-box', '.home-command', '.home-next'].flatMap((q) => shown(q).filter((el) => !el.matches('.phrase, .button') || [...el.parentElement.children].find((e) => e.checkVisibility()) === el).map((el) => [q, box(el).left])),
      wide: ['.home-box', '.home-command'].map((q) => [q, one(q).right]),
      stages: shown('.stage').map(box),
      pictures: shown('.art').length,
      controls: shown('.home a, .home button, .version-band a').map((el) => [el.textContent.trim() || el.getAttribute('aria-label'), box(el).height]),
      // The size on the screen of each word in a picture: its font size, the
      // scale of its tag and that of the drawing; and the plate, the tag or
      // the circle that the word stands in.
      words: shown('.art text').map((el) => {
        const scale = new DOMMatrix(getComputedStyle(el.closest('.tag') ?? el).transform).a;
        const frame = el.closest('.plate, .tag, .sender')?.querySelector('rect, circle');
        return [el.textContent, parseFloat(getComputedStyle(el).fontSize) * scale * el.ownerSVGElement.getBoundingClientRect().width / el.ownerSVGElement.viewBox.baseVal.width, box(el), frame && box(frame)];
      }),
    };
  });
}

async function checkLayout(page, phone) {
  const got = await measure(page);
  const { viewport } = got;
  assert.ok(got.scroll <= viewport.width, `no overall horizontal scroll (${got.scroll} px)`);
  for (const [name, part] of [['band', got.band], ['footer', got.footer]]) for (const edge of ['left', 'right']) assert.ok(Math.abs(part[edge] - got.header[edge]) <= 1, `the ${name} and the header share the ${edge} edge`);
  assert.ok(got.left.length >= 8, 'the title, the button, the headings, the box and the command are measured');
  for (const [name, left] of got.left) assert.ok(Math.abs(left - got.header.left) <= 1, `${name} starts at ${left}, not at the common left edge ${got.header.left}`);
  for (const [name, right] of got.wide) assert.ok(Math.abs(right - got.header.right) <= 1, `${name} ends at the common right edge`);
  assert.equal(got.pictures, 5, 'one drawing of each picture is visible');
  for (const stage of got.stages) assert.ok(stage.left <= 0.5 && stage.right >= viewport.client - 0.5, 'the pictures use the width of the screen');
  for (const [name, height] of got.controls) assert.ok(height >= 24, `${name}: a target of ${height} px, under 24`);
  checkWords(got.words, viewport.width);
  // The first screen holds the title, the button and the whole picture.
  assert.ok(got.title.top >= got.bandBottom && got.primary.top > got.title.bottom && got.first.top >= got.primary.bottom - 0.5, 'the title, the buttons and the picture follow the band');
  assert.ok(got.first.bottom <= viewport.height, `the first picture ends at ${got.first.bottom} px, below the first screen of ${viewport.height} px`);
  const share = got.stages[0].height / (viewport.height - got.bandBottom);
  assert.ok(share >= SHARE.first, `the first picture takes ${(share * 100).toFixed(0)}% of the first screen below the band, under ${SHARE.first * 100}%`);
  const all = got.stages.reduce((sum, stage) => sum + stage.height, 0) / got.height;
  assert.ok(all >= SHARE.page, `the pictures take ${(all * 100).toFixed(0)}% of the page, under ${SHARE.page * 100}%`);
  const limit = phone ? HEIGHT.phone : HEIGHT.pc;
  assert.ok(got.height <= limit, `the page is ${got.height} px high, over ${limit}`);
}

// The picture that the HTML holds, and what is on the screen.
const drawn = (page) => page.evaluate(async () => {
  const source = new DOMParser().parseFromString(await (await fetch(location.href)).text(), 'text/html');
  const state = (root) => [...root.querySelectorAll('.art')].map((art) => [...art.querySelectorAll('path')].map((el) => el.getAttribute('d')).join());
  const hidden = [...document.querySelectorAll('.art.first :is(.one, .request, .gap, .tube, .ring, text)')].filter((el) => el.closest('.art').checkVisibility() && (Number(getComputedStyle(el).opacity) < 1 || (getComputedStyle(el).strokeDasharray !== 'none'))).length;
  return { same: state(source).join('|') === state(document).join('|'), hidden };
});
const animations = (page) => page.evaluate(() => document.getAnimations().map((a) => {
  const { endTime, iterations, progress } = a.effect.getComputedTiming();
  const target = a.effect.target;
  return { clock: a.timeline instanceof DocumentTimeline, first: !!target.closest?.('.art.first'), scene: !!target.closest?.('.scene .art, .art.gather'), end: Number(endTime), iterations, progress };
}));

async function checkMotion(page, reduced) {
  if (reduced) {
    await page.waitForTimeout(200);
    assert.deepEqual(await animations(page), [], 'reduced motion stops every animation');
    assert.deepEqual(await drawn(page), { same: true, hidden: 0 }, 'reduced motion shows the finished pictures');
    return;
  }
  const start = await animations(page);
  const clock = start.filter((a) => a.clock);
  assert.ok(clock.length && !(await drawn(page)).same, 'the first picture moves after the load');
  for (const a of clock) assert.ok(a.first && a.iterations === 1 && a.end <= MOTION_END, `a clock moves only the first picture, once and for ${MOTION_END} ms at most: ${JSON.stringify(a)}`);
  const scroll = start.filter((a) => !a.clock);
  if (await page.evaluate(() => CSS.supports('animation-timeline: view()'))) assert.ok(scroll.length >= 25, `the scenes follow the scroll position (${scroll.length} animations)`);
  assert.ok(scroll.every((a) => a.scene), 'only the scenes and the lines above the prompt follow the scroll position');
  await page.waitForTimeout(MOTION_END);
  assert.deepEqual((await animations(page)).filter((a) => a.clock), [], `nothing moves on its own ${MOTION_END} ms after the load`);
  assert.deepEqual(await drawn(page), { same: true, hidden: 0 }, 'the motion ends in the picture of the HTML');
  // Each scene is finished when it stands in the middle of the screen.
  for (const scene of ['route', 'budget', 'tools']) {
    const open = await page.evaluate(async (name) => {
      const section = document.querySelector(`.scene-${name}`);
      const { top, height } = section.getBoundingClientRect();
      scrollTo(0, scrollY + top + height / 2 - innerHeight / 2 + innerHeight * 0.05);
      await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
      return document.getAnimations().filter((a) => section.contains(a.effect.target) && a.effect.target.checkVisibility() && a.effect.getComputedTiming().progress !== 1).length;
    }, scene);
    assert.equal(open, 0, `the scene ${scene} is finished in the middle of the screen (${open} animations are not)`);
  }
  await page.emulateMedia({ media: 'print' });
  assert.equal((await animations(page)).length, 0, 'a printed page has the finished pictures');
  await page.emulateMedia({ media: 'screen' });
  await page.evaluate(() => scrollTo(0, 0));
}

// At the end of the page, every picture is finished: in a high window the
// page ends before its last pictures come to the middle of the screen.
async function checkEnd(page) {
  const { moving, open } = await page.evaluate(async () => {
    scrollTo(0, document.documentElement.scrollHeight);
    await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
    const all = document.getAnimations().filter((a) => !(a.timeline instanceof DocumentTimeline) && a.effect.target.checkVisibility());
    return { moving: all.length, open: all.filter((a) => a.effect.getComputedTiming().progress !== 1).map((a) => `${a.effect.target.closest('section').className} ${a.effect.target.getAttribute('class')}`) };
  });
  assert.deepEqual(open, [], 'every picture is finished at the end of the page');
  return moving;
}

// The command as text that the reader selects, in the words and the lines
// that the browser copies. A shell must read it to its end.
async function checkCommandByHand(page) {
  const text = (await page.evaluate(() => getSelection().toString())).trimEnd();
  assert.equal(text, COMMAND_BY_HAND, 'the command copied by hand keeps its line breaks');
  execFileSync('sh', ['-n'], { input: text });
}

// The places of everything that a press must not move, in the document
const places = (page) => page.evaluate(() => JSON.stringify([document.documentElement.scrollHeight, ...[...document.querySelectorAll('.home .button, .home-command button, .home-box, .scene, .art')].filter((el) => el.checkVisibility()).map((el) => { const r = el.getBoundingClientRect(); return [r.left, r.top + scrollY, r.width, r.height].map(Math.round); })]));

async function checkCopy(page, engine) {
  const buttons = page.locator('.home button[data-copy]');
  assert.equal(await buttons.count(), 3);
  const prompt = await page.locator('#home-prompt').textContent();
  const shown = page.locator('#home-shown');
  const status = page.locator('#home-status');
  const copied = await status.getAttribute('data-copied'), failed = await status.getAttribute('data-failed');
  const read = (text) => page.waitForFunction(async (want) => (await navigator.clipboard.readText()) === want, text);
  for (const enlarged of [false, true]) {
    if (enlarged) await page.evaluate(() => { document.documentElement.style.fontSize = '200%'; });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `no horizontal scroll at ${enlarged ? 200 : 100}% text`);
    const before = await places(page);
    for (const [i, key] of [[0, 'Enter'], [0, 'Space'], [1, null], [2, null]]) {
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
    else assert.equal((await page.evaluate(() => getSelection().toString())).trim(), prompt, 'the text to copy by hand is selected');
    assert.equal(await places(page), before, 'a failure moves nothing');
    await page.mouse.click(2, 2);
    assert.equal(await button.getAttribute('data-state'), null, 'a click elsewhere ends the failure');
  }
  assert.ok(!(await shown.isVisible()), 'a click elsewhere closes the shown prompt');
}

async function checkGuide(page, route, copy, scripts = true) {
  const href = `${route === '/ja/' ? '/ja' : ''}/guides/proxy-examples/#${SECTIONS[route][1]}`;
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
    ['.scene-route h2', `${prefix}/guides/proxy-examples/#${SECTIONS[route][0]}`],
    ['.scene-budget h2', `${prefix}/guides/proxy-examples/#${SECTIONS[route][1]}`],
    ['.scene-tools h2', `${prefix}/guides/mcp-tool-authorization/`],
    ['.home-docker', `${prefix}/guides/agent-proxy/#${prefix ? 'リクエストを送る' : 'send-a-request'}`],
    ['.site-header', `${prefix}/docs/`],
  ];
  if (await page.locator('.version-band a[href^="/v2/"]').count()) destinations.push(['.version-band', `/v2${prefix}/`]);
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
  assert.ok(await page.locator('.home-box').evaluate((el) => el.getBoundingClientRect().top < innerHeight), 'the link leads to the prompt');
  const hidden = await page.locator('.art.first :is(.one, .ring, .tube, text)').evaluateAll((all) => all.filter((el) => el.closest('.art').checkVisibility() && Number(getComputedStyle(el).opacity) < 1).length);
  assert.equal(hidden, 0, 'the first picture is finished without JavaScript');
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
  for (const engine of [chromium, webkit]) {
    const browser = await engine.launch();
    try {
      for (const route of routes) for (const viewport of patternsFor(engine.name())) {
        const phone = viewport.width === PHONE.width;
        for (const colorScheme of ['light', 'dark']) for (const reducedMotion of ['reduce', 'no-preference']) {
          const copy = engine === chromium;
          const reduced = reducedMotion === 'reduce';
          const context = await browser.newContext({
            viewport, colorScheme, reducedMotion,
            ...(copy ? { permissions: ['clipboard-read', 'clipboard-write'] } : {}),
          });
          const page = await context.newPage();
          const errors = [];
          page.on('pageerror', (error) => errors.push(error.message));
          try {
            await page.goto(server.url + route);
            await checkMotion(page, reduced);
            await page.evaluate(() => document.fonts.ready);
            await checkLayout(page, phone);
            await checkCopy(page, engine);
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
        // Between the two patterns the words of the pictures have a scale of
        // their own, and WebKit once drew them outside their plates there.
        for (const width of WIDTHS) {
          const page = await browser.newPage({ viewport: { width, height: 900 }, reducedMotion: 'reduce' });
          try {
            await page.goto(server.url + route);
            await page.evaluate(() => document.fonts.ready);
            const got = await measure(page);
            assert.ok(got.scroll <= width, `no overall horizontal scroll at ${width} px (${got.scroll} px)`);
            checkWords(got.words, width);
          } catch (error) {
            await failed(`${engine.name()} ${route} ${width}px, the words of the pictures`, page, error);
          } finally {
            await page.close();
          }
        }
        // The height of the window decides, not the language or the theme.
        if (route === routes[0]) for (const [width, height] of TALL) {
          const page = await browser.newPage({ viewport: { width, height } });
          try {
            await page.goto(server.url + route);
            await page.evaluate(() => document.fonts.ready);
            const moving = await checkEnd(page);
            if (await page.evaluate(() => CSS.supports('animation-timeline: view()'))) assert.equal(moving > 0, height <= 1350, `the scenes move in a window of ${height} px (${moving} animations), and only up to 1350 px`);
          } catch (error) {
            await failed(`${engine.name()} ${route} ${width}x${height}, the end of the page`, page, error);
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
} finally {
  await server.close();
}
console.log(`check-home-interaction: ${states} Chromium/WebKit states and ${noScriptStates} without JavaScript; shared edges, words of 14px or more inside their places in the pictures (also at ${WIDTHS.join(', ')} px), the first screen and the height of the page; the motion runs once within ${MOTION_END} ms, only in the first picture, and ends in the picture of the HTML; every picture is finished at the end of the page in windows up to ${Math.max(...TALL.map(([, height]) => height))} px high; the three copy buttons work with the mouse and the keyboard, at 100% and 200% text and with a refused clipboard, and move nothing; a shell reads the command that a reader selects; six source snippets of the linked guide fit and copy exactly; every link of the page leads to its entry; the development notice shares the edges of the not-found content (${notFound} pattern(s))`);

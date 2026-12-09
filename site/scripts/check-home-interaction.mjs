// The home page's install commands and nginx/Ruby examples are readable
// with or without JavaScript. Copying keeps the source bytes, and the
// install and docs links work in Chromium and WebKit.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { chromium, webkit } from 'playwright';
import { serve } from './lib/serve.mjs';
import { patternsFor } from './lib/patterns.mjs';
import { serveBadgeFixture } from './lib/project-badges.mjs';
import { examples } from '../src/lib/home-examples.mjs';

const site = path.resolve(new URL('..', import.meta.url).pathname);
const server = await serve(path.join(site, 'dist'));
const routes = ['/', '/ja/'];
const codeText = (pre) => pre.locator('.ec-line').allTextContents().then((lines) => lines.map((line) => line.replace(/\n$/, '')).join('\n'));

async function checkBlock(pre, expected) {
  assert.ok(await pre.isVisible(), 'the code block is visible');
  assert.ok(await pre.evaluate((el) => el.scrollWidth <= el.clientWidth + 1), 'the code block fits without horizontal scrolling');
  assert.equal(await codeText(pre), expected, 'the code block displays the original source');
}

async function checkHome(page, copy) {
  const install = page.locator('section[aria-labelledby="install-title"] .install-row pre');
  const home = page.locator('.home-v3');
  const samples = home.locator('.sample-item');
  assert.equal(await install.count(), 2, 'both installation methods show commands');
  assert.equal(await samples.count(), 3, 'three static samples');
  assert.equal(await home.locator('pre').count(), 8, 'only install commands and sample pairs are rendered');
  assert.deepEqual(await home.locator('a').evaluateAll((links) => links.filter((a) => /[→↓]\s*$/.test(a.textContent)).map((a) => a.textContent)), [], 'links do not carry trailing arrows');
  assert.ok(await page.locator('h1#_top').isVisible());
  const expected = [];
  for (const pre of await install.all()) {
    const commands = await codeText(pre);
    await checkBlock(pre, commands);
    expected.push(commands);
  }
  for (const id of ['route', 'usage', 'budget']) {
    const example = examples[id];
    const item = home.locator(`.sample-item[data-example="${id}"]`);
    const blocks = item.locator('.sample-pair pre');
    assert.equal(await blocks.count(), 2, `${id} has two visible blocks`);
    for (const [i, source] of [example.nginx, example.ruby].entries()) {
      const code = source.code.trimEnd();
      await checkBlock(blocks.nth(i), code);
      expected.push(code);
    }
  }
  const reading = await home.evaluate(el => {
    const bounds = node => { const r = node.getBoundingClientRect(); return {left:r.left, right:r.right, top:r.top, bottom:r.bottom, width:r.width}; };
    const column = bounds(el);
    const samples = [...el.querySelectorAll('.sample-item')].map(item => [
      item.querySelector('h3'), item.querySelector('.sample-intro p'),
      ...item.querySelectorAll('.sample-pair > *'), item.querySelector('.sample-sources'),
    ].map(bounds));
    const banner = document.querySelector('[data-banner="v3"]');
    return {column, viewport:innerWidth, samples, banner:banner ? bounds(banner) : null, title:bounds(el.querySelector('h1'))};
  });
  assert.ok(reading.column.width <= 681, 'the reading column stays within 680px');
  assert.ok(Math.abs(reading.column.left + reading.column.right - reading.viewport) <= 2, 'the reading column is centered');
  if (reading.banner) {
    assert.ok(Math.abs(reading.banner.left - reading.column.left) <= 1 && Math.abs(reading.banner.right - reading.column.right) <= 1, 'the development notice shares the content reading width and axis');
    assert.ok(reading.banner.bottom < reading.title.top, 'the notice precedes the hero without overlap');
  }
  for (const sequence of reading.samples) for (const [i, box] of sequence.entries()) {
    assert.ok(Math.abs(box.left - reading.column.left) <= 1, 'heading, explanation, configuration, handler and sources share a reading axis');
    if (i) assert.ok(box.top >= sequence[i - 1].bottom - 1, 'the next part follows below the previous part without a horizontal jump or overlap');
  }
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false, 'no overall horizontal scroll');
  if (copy) {
    const buttons = home.locator('.copy button');
    assert.equal(await buttons.count(), expected.length);
    for (const [i, code] of expected.entries()) {
      const button = buttons.nth(i);
      assert.equal((await button.getAttribute('data-code')).replaceAll('\x7f', '\n'), code, 'the copy payload matches the displayed source');
      await button.click();
      await page.waitForFunction(async (source) => (await navigator.clipboard.readText()) === source, code);
    }
  }
}

async function followLinks(page, route) {
  const homeUrl = server.url + route;
  const prefix = route === '/ja/' ? '/ja' : '';
  const install = page.locator('.v3-intro a[href="#install-title"]');
  await install.focus();
  await page.keyboard.press('Enter');
  await page.waitForURL(homeUrl + '#install-title');
  const title = page.locator('#install-title');
  assert.ok(await title.isVisible());
  assert.ok(await title.evaluate((el) => {
    const box = el.getBoundingClientRect();
    const header = document.querySelector('header.header').getBoundingClientRect();
    return box.top >= header.bottom - 1 && box.bottom <= innerHeight;
  }), 'the install anchor places the heading below the sticky header');

  const destinations = [
    ['.install-row[data-install="source"]', `${prefix}/guides/install/`],
    ['.install-row[data-install="docker"]', `${prefix}/guides/agent-proxy/`],
    ['.v3-intro .actions', `${prefix}/docs/`],
    ['.v3-intro .v3-meta', `${prefix}/docs/`],
    ['.v3-intro .v3-meta', route === '/ja/' ? '/v2/ja/' : '/v2/'],
  ];
  if (await page.locator('[data-banner="v3"]').count()) destinations.unshift(['[data-banner="v3"]', route === '/ja/' ? '/v2/ja/' : '/v2/']);
  for (const [from, href] of destinations) {
    const link = page.locator(`${from} a[href="${href}"]`);
    await link.click();
    await page.waitForURL(server.url + href);
    assert.ok(await page.locator('main h1#_top').isVisible(), `${href} opens a documentation entry`);
    await page.goto(homeUrl);
  }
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
try {
  for (const engine of [chromium, webkit]) {
    const browser = await engine.launch();
    try {
      for (const route of routes) for (const viewport of patternsFor(engine.name())) {
        for (const colorScheme of ['light', 'dark']) for (const reducedMotion of ['reduce', 'no-preference']) {
          const copy = engine === chromium;
          const context = await browser.newContext({
            viewport, colorScheme, reducedMotion,
            ...(copy ? { permissions: ['clipboard-read', 'clipboard-write'] } : {}),
          });
          await serveBadgeFixture(context);
          const page = await context.newPage();
          const label = `${engine.name()} ${route} ${viewport.width}px ${colorScheme} ${reducedMotion}`;
          try {
            await page.goto(server.url + route);
            await page.evaluate(() => document.fonts.ready);
            await checkHome(page, copy);
            if (colorScheme === 'light' && reducedMotion === 'reduce') await followLinks(page, route);
            states++;
          } catch (error) {
            console.error(`check-home-interaction: ${label}`);
            const dir = path.join(site, 'build-screenshots/interaction');
            fs.mkdirSync(dir, { recursive: true });
            await page.screenshot({ path: path.join(dir, 'failure.png'), fullPage: true, scale: 'css' }).catch(() => {});
            throw error;
          } finally {
            await context.close();
          }
        }
        if (route === routes[0]) {
          const context = await browser.newContext({ viewport });
          try {
            const page = await context.newPage();
            await page.goto(server.url + '/404.html');
            await page.evaluate(() => document.fonts.ready);
            if (await checkNotFound(page)) notFound++;
          } catch (error) {
            console.error(`check-home-interaction: ${engine.name()} /404.html ${viewport.width}px`);
            throw error;
          } finally {
            await context.close();
          }
        }
        const context = await browser.newContext({ javaScriptEnabled: false, viewport });
        try {
          await serveBadgeFixture(context);
          const page = await context.newPage();
          await page.goto(server.url + route);
          await page.evaluate(() => document.fonts.ready);
          await checkHome(page, false);
          noScriptStates++;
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
console.log(`check-home-interaction: ${states} Chromium/WebKit states and ${noScriptStates} without JavaScript; samples fit the page, real clipboard bytes match in Chromium, and install and versioned documentation links work; the notice of the not-found page shares the edges of its content in ${notFound} pattern(s)`);

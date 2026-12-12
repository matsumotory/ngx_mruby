// The short home page leads to complete nginx/Ruby examples, with or
// without JavaScript. Navigation roles, shared axes and release proximity
// are measured; displayed and copied guide snippets retain source bytes.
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

async function checkHome(page, copy) {
  const home = page.locator('.home-v3');
  const install = home.locator('section[aria-labelledby="install-title"] pre');
  assert.equal(await install.count(), 1, 'one short quick start is visible');
  assert.equal(await home.locator('pre').count(), 1, 'detailed configuration belongs in the linked guide');
  assert.equal(await home.locator('.documentation-groups > div').count(), 3, 'documentation has three task groups');
  assert.deepEqual(await home.locator('a').evaluateAll((links) => links.filter((a) => /[→↓]\s*$/.test(a.textContent)).map((a) => a.textContent)), [], 'links do not carry trailing arrows');
  assert.ok(await page.locator('h1#_top').isVisible());
  const commands = await codeText(install);
  await checkBlock(install, commands);
  const reading = await home.evaluate(el => {
    const bounds = node => { const r = node.getBoundingClientRect(); return {left:r.left, right:r.right, top:r.top, bottom:r.bottom, width:r.width}; };
    const textBounds = node => { const range = document.createRange(); range.selectNodeContents(node); return bounds(range); };
    return {
      column: bounds(el), viewport: innerWidth,
      header: bounds(document.querySelector('.site-header')),
      footer: bounds(document.querySelector('.footer-inner')),
      prose: [...el.querySelectorAll('.lede, .home-section > p, .expressive-code')].map(bounds),
      features: [...el.querySelectorAll('.capability-list > li')].map(node => ({
        item: bounds(node), title: bounds(node.querySelector('h3')), text: bounds(node.querySelector('p')),
      })),
      sections: [...el.querySelectorAll(':scope > section')].map(bounds),
      headings: [...el.querySelectorAll('.home-section > h2')].map(node => ({heading:bounds(node), next:bounds(node.nextElementSibling)})),
      groups: [...el.querySelectorAll('.documentation-groups > div')].map(node => ({heading:bounds(node.querySelector('h3')), list:bounds(node.querySelector('ul'))})),
      releases: [...el.querySelectorAll('.release-row')].map(row => ({label:textBounds(row.querySelector('dt')), value:bounds(row.querySelector('dd a'))})),
      nav: [...el.querySelectorAll('nav a, .v3-meta a')].map(node => ({text:node.textContent, decoration:getComputedStyle(node).textDecorationLine, height:bounds(node).bottom-bounds(node).top})),
      inline: [...el.querySelectorAll('.roadmap-note a')].map(node => { const s=getComputedStyle(node); return {decoration:s.textDecorationLine, thickness:s.textDecorationThickness, offset:parseFloat(s.textUnderlineOffset), color:s.color, underline:s.textDecorationColor}; }),
      banner: (node => node ? bounds(node) : null)(document.querySelector('[data-banner="v3"]')),
      title: bounds(el.querySelector('h1')),
    };
  });
  assert.ok(reading.column.width <= 1121, 'the common container stays within 1120px');
  if (reading.banner) {
    assert.ok(Math.abs(reading.banner.left - reading.column.left) <= 1 && Math.abs(reading.banner.right - reading.column.right) <= 1, `the development notice shares the edges of the home container (notice ${reading.banner.left}-${reading.banner.right}, home ${reading.column.left}-${reading.column.right})`);
    assert.ok(reading.banner.bottom < reading.title.top, 'the notice precedes the hero without overlap');
  }
  assert.ok(Math.abs(reading.column.left + reading.column.right - reading.viewport) <= 2, 'the outer container is centered');
  for (const edge of ['left', 'right']) for (const region of ['header', 'footer']) {
    assert.ok(Math.abs(reading.column[edge] - reading[region][edge]) <= 1, `home and ${region} share the ${edge} edge`);
  }
  for (const box of reading.prose) {
    assert.ok(box.width <= 681, 'continuous prose and code stay within 680px');
    assert.ok(Math.abs(box.left - reading.column.left) <= 1, 'prose and code follow the common left axis');
  }
  assert.equal(reading.features.length, 3);
  for (const [i, {item, title, text}] of reading.features.entries()) {
    assert.ok(text.width <= 681 && Math.abs(title.left - text.left) <= 1, 'each description follows its own heading');
    assert.ok(text.top >= title.bottom && text.top - title.bottom <= 13, 'keep the explanation next to its heading');
    if (reading.viewport >= 800) {
      assert.ok(Math.abs(title.top - reading.features[0].title.top) <= 1, 'parallel headings align');
      if (i) assert.ok(item.left > reading.features[i - 1].item.right, 'peer features are separate columns');
    } else if (i) assert.ok(item.top > reading.features[i - 1].item.bottom, 'phone features stack in source order');
  }
  for (const [i, section] of reading.sections.entries()) if (i) assert.ok(section.top - reading.sections[i-1].bottom >= 95, 'major sections have the agreed 96px separation');
  for (const {heading, next} of reading.headings) assert.ok(next.top - heading.bottom >= 11, 'the heading has a visible gap before its content');
  for (const {heading, list} of reading.groups) assert.ok(Math.abs(list.top - heading.bottom - 12) <= 1, 'documentation headings have 12px below');
  assert.equal(reading.releases.length, 2);
  for (const {label, value} of reading.releases) {
    assert.ok(value.left >= label.right, 'the release value follows its label');
    assert.ok(value.left - label.right <= 80, `release labels and values stay close (${value.left-label.right}px)`);
    assert.ok(Math.abs(value.top - label.top) <= 12, 'the version remains on the same release row');
  }
  assert.ok(reading.nav.length > 10);
  for (const link of reading.nav) {
    assert.equal(link.decoration, 'none', `navigation has no persistent underline: ${link.text}`);
    assert.ok(link.height >= 24, `navigation has a 24px target: ${link.text}`);
  }
  assert.equal(reading.inline.length, 1, 'a prose link remains to verify the distinct inline role');
  for (const link of reading.inline) {
    assert.ok(link.decoration.includes('underline'), 'inline prose keeps an underline');
    assert.equal(link.thickness, '1px');
    assert.ok(link.offset >= 3, 'the prose underline is offset from the text');
    assert.notEqual(link.underline, link.color, 'the resting prose underline is subdued');
  }
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false, 'no overall horizontal scroll');
  if (copy) {
    const navLink = home.locator('.documentation-links a').first();
    await navLink.hover();
    assert.ok((await navLink.evaluate(el => getComputedStyle(el).textDecorationLine)).includes('underline'), 'hover identifies a navigation link');
    await page.mouse.move(0, 0);
    await navLink.focus();
    assert.equal(await navLink.evaluate(el => el === document.activeElement && getComputedStyle(el).outlineStyle !== 'none' && parseFloat(getComputedStyle(el).outlineWidth) >= 2), true, 'navigation retains a visible keyboard focus outline');
  }
  await checkCopies(page, home, [commands], copy);
}

async function checkGuide(page, route, copy, scripts = true) {
  const href = `${route === '/ja/' ? '/ja' : ''}/guides/proxy-examples/`;
  const link = page.locator(`.capability-guides a[href="${href}"]`);
  await link.focus();
  await page.keyboard.press('Enter');
  await page.waitForURL(server.url + href);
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
    ['.quickstart-links', `${prefix}/guides/install/`],
    ['.quickstart-links', `${prefix}/guides/agent-proxy/#${prefix ? 'リクエストを送る' : 'send-a-request'}`],
    ['.v3-intro .actions', `${prefix}/docs/`],
    ['.v3-intro .v3-meta', `${prefix}/docs/`],
    ['.v3-intro .v3-meta', route === '/ja/' ? '/v2/ja/' : '/v2/'],
  ];
  if (await page.locator('[data-banner="v3"]').count()) destinations.unshift(['[data-banner="v3"]', route === '/ja/' ? '/v2/ja/' : '/v2/']);
  for (const [from, href] of destinations) {
    const link = page.locator(`${from} a[href="${href}"]`);
    await link.click();
    await page.waitForURL(new URL(href, server.url).href);
    if (href.includes('#')) {
      const target = page.locator('h3:target');
      assert.ok(await target.evaluate(el => el.getBoundingClientRect().top >= 0 && el.getBoundingClientRect().bottom <= innerHeight), 'the request step is in view');
      const request = page.locator('.site-markdown-content pre').nth(1);
      assert.match(await codeText(request), /^curl -K team\.conf [^\n]+\ndocker compose logs /);
    }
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
            await checkGuide(page, route, copy);
            if (colorScheme === 'light' && reducedMotion === 'reduce') {
              await page.goto(server.url + route);
              await followLinks(page, route);
            }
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
          await checkGuide(page, route, false, false);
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
console.log(`check-home-interaction: ${states} Chromium/WebKit states and ${noScriptStates} without JavaScript; shared axes, release proximity and link roles checked; home quick start and six relocated source snippets fit and copy exactly; guide entry, install and versioned links work; the development notice shares the edges of the home and of the not-found content (not-found in ${notFound} pattern(s))`);

// The home pages in the browser: the AI gateway section
// (AgentGatewayHome.astro) and the local trial, in both engines, both
// languages, both themes and with reduced motion on and off.
//
// - the AI gateway reads as one sequence: the comparison of the two APIs,
//   then the three steps (the access handler, the event filter, the log
//   handler) in that order, each below the one before, with headings in
//   the h3 role; nothing in it is folded, and it has no control;
// - no code block and no table of the section or of the trial scrolls
//   sideways, and the page does not either;
// - the copy buttons copy the source text: the parts of proxy.rb, the log
//   lines of examples/agent-proxy, and the commands and
//   the request of examples/start (Chromium, with the real clipboard);
// - the page sends no request while it is read and its code is copied;
// - without JavaScript the section shows the same text.
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import { chromium, webkit } from 'playwright';
import { serve } from './lib/serve.mjs';
import { patternsFor } from './lib/patterns.mjs';
import { serveBadgeFixture } from './lib/project-badges.mjs';
import { agentGatewayExample } from '../src/lib/agent-gateway-example.mjs';
const site = path.resolve(new URL('..', import.meta.url).pathname);
const server = await serve(path.join(site, 'dist'));
let count = 0;
const repo = path.dirname(site);
const gateway = agentGatewayExample(repo);
const walkthrough = fs.readFileSync(path.join(repo, 'examples/start/README.md'), 'utf8');
const canonicalStart = walkthrough.match(/```console\n([\s\S]*?)\n```/)[1].split('\n').filter(line => line.startsWith('$ ')).map(line => line.slice(2)).join('\n');
const canonicalRequest = walkthrough.match(/```console\n\$ (curl -K client\.conf[^\n]+)\n/)[1];
async function copyExact(page, button, expected) {
  assert.equal((await button.getAttribute('data-code')).replaceAll('\x7f', '\n'), expected, 'copy data differs from canonical source');
  await button.click();
  await page.waitForFunction(async expected => (await navigator.clipboard.readText()) === expected, expected);
}
const gatewayText = page => page.locator('.v3-gateway').evaluate(el => el.innerText.replace(/\s+/g, ' ').trim());
try {
  for (const engine of [chromium, webkit]) {
    const browser = await engine.launch();
    let lastPage, lastState;
    try {
      for (const route of ['/', '/ja/']) for (const { width, height } of patternsFor(engine.name())) for (const reducedMotion of ['reduce', 'no-preference']) for (const colorScheme of ['light', 'dark']) {
        const context = await browser.newContext({ viewport: { width, height }, colorScheme, reducedMotion,
          ...(engine === chromium ? { permissions: ['clipboard-read', 'clipboard-write'] } : {}) });
        // The badge of the line of the CI state in the hero comes from a local stand-in,
        // never from GitHub or bestpractices.dev.
        await serveBadgeFixture(context);
        const page = await context.newPage();
        lastPage = page; lastState = `${engine.name()} ${route} ${width} ${reducedMotion} ${colorScheme}`;
        await page.goto(server.url + route);
        await page.evaluate(() => document.fonts.ready);
        // Exclude Pagefind's unrelated lazy initialization from the traffic.
        await page.locator('#site__search .pagefind-ui__search-input').waitFor({ state: 'attached' });
        await page.waitForFunction(() => [...document.querySelectorAll('.project-quality img')].every(image => image.complete && image.naturalWidth > 0));
        await page.locator('.project-quality img').evaluateAll(images => Promise.all(images.map(image => image.decode())));
        await page.evaluate(() => scrollTo(0, 0));
        const requests = [];
        page.on('request', r => requests.push(r.url()));
        assert.deepEqual(await page.locator('.home-v3 a').evaluateAll(links => links.filter(a => /[→↓]\s*$/.test(a.textContent)).map(a => a.textContent)), [], 'links use layout, not trailing arrows');

        const section = page.locator('.v3-gateway');
        assert.equal(await section.locator('details, button:not(.copy button), [role="button"], input, select').count(), 0, 'the AI gateway folds nothing and has no control');
        const steps = await section.locator('.gateway-steps > li').evaluateAll(items => items.map(el => {
          const box = el.getBoundingClientRect();
          const h3 = el.querySelector('h3');
          return { step: el.dataset.step, top: box.top, bottom: box.bottom, size: h3 && getComputedStyle(h3).fontSize };
        }));
        assert.deepEqual(steps.map(s => s.step), ['access', 'event-filter', 'log'], 'the steps are the access handler, the event filter and the log handler');
        assert.ok(steps.every((s, i) => i === 0 || s.top >= steps[i - 1].bottom - 1), 'each step follows the one before');
        const h3Size = await page.locator('.v3-shared-dict h3').first().evaluate(el => getComputedStyle(el).fontSize);
        assert.ok(steps.every(s => s.size === h3Size), `the headings of the steps take the h3 role (${h3Size}): ${JSON.stringify(steps.map(s => s.size))}`);
        const order = await section.evaluate(el => {
          const top = sel => el.querySelector(sel).getBoundingClientRect().top;
          return [top('h2'), top('.gateway-apis'), top('.gateway-steps'), top('.gateway-source'), top('.gateway-notes'), top('.gateway-next')];
        });
        assert.ok(order.every((y, i) => i === 0 || y > order[i - 1]), `the section reads heading, table, steps, sources, notes: ${order}`);
        // The input mark only on the models, the result mark only on the
        // providers and their credentials (DESIGN.md, value marks).
        const marks = await section.evaluate(el => ({
          input: [...new Set([...el.querySelectorAll('.trace-input')].map(m => m.textContent))].sort(),
          result: [...new Set([...el.querySelectorAll('.trace-result')].map(m => m.textContent))].sort(),
        }));
        assert.deepEqual(marks.input, gateway.requests.map(r => r.model).sort(), 'the input mark is on the models only');
        // The provider's id is the same token in the table and in the log
        // line, where the mark takes its quotes.
        assert.deepEqual(marks.result, gateway.requests.flatMap(r => [r.provider, `"${r.provider}"`, r.credential]).sort(), 'the result mark is on the ids of the providers and their credentials only');

        for (const el of await page.locator('.home-v3 :is(pre, table):visible').all()) {
          assert.ok(await el.evaluate(el => el.scrollWidth <= el.clientWidth + 1), `${route} ${width}: a code block or a table scrolls sideways`);
        }
        if (engine === chromium) {
          const buttons = section.locator('.copy button');
          const expected = [gateway.code.admit, gateway.code.readUsage, gateway.code.charge, gateway.code.logLines];
          assert.equal(await buttons.count(), expected.length);
          for (const [i, text] of expected.entries()) await copyExact(page, buttons.nth(i), text);
          await copyExact(page, page.locator('.v3-try .copy button').first(), canonicalStart);
          await copyExact(page, page.locator('.try-next .copy button'), canonicalRequest);
        }
        assert.deepEqual(requests, [], 'reading and copying sent a network request');
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
        await context.close(); count++;
      }
      for (const route of ['/', '/ja/']) {
        const withJs = await browser.newContext({ viewport: patternsFor(engine.name())[0] });
        const page = await withJs.newPage(); await page.goto(server.url + route);
        const text = await gatewayText(page);
        await withJs.close();
        const context = await browser.newContext({ javaScriptEnabled: false, viewport: patternsFor(engine.name())[0] });
        const plain = await context.newPage(); await plain.goto(server.url + route);
        assert.equal(await gatewayText(plain), text, 'the AI gateway shows the same text without JavaScript');
        assert.equal(await plain.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
        await context.close();
      }
    } catch (error) {
      console.error(`check-home-interaction state: ${lastState}`);
      if (lastPage && !lastPage.isClosed()) {
        const dir = path.join(site, 'build-screenshots/interaction');
        fs.mkdirSync(dir, { recursive: true });
        await lastPage.screenshot({ path: path.join(dir, 'failure.png'), fullPage: true, scale: 'css' }).catch(() => {});
      }
      throw error;
    } finally { await browser.close(); }
  }
} finally { await server.close(); }
console.log(`check-home-interaction: ${count} Chromium/WebKit states; the AI gateway reads as one sequence of three steps with the marks on the models and the providers, nothing folded, no code or table scrolls sideways, no network request; real clipboard bytes checked in Chromium; the same text without JavaScript in both engines`);

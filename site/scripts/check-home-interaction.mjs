// One executable local example: request model -> verbatim Ruby mapping ->
// selected upstream/credential -> mock response. The browser sends no API call.
// Preserve source copies, keyboard control, finite/reduced motion and wrapping.
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import { chromium, webkit } from 'playwright';
import { serve } from './lib/serve.mjs';
import { patternsFor } from './lib/patterns.mjs';
import { loadSample } from './lib/samples.mjs';
import { serveBadgeFixture } from './lib/project-badges.mjs';
const site = path.resolve(new URL('..', import.meta.url).pathname);
const server = await serve(path.join(site, 'dist'));
let count = 0;
const repo = path.dirname(site);
const handler = fs.readFileSync(path.join(repo, 'examples/start/route.rb'), 'utf8');
const canonicalMapping = handler.slice(handler.indexOf('  routes = {'), handler.indexOf('\n  begin')).trimEnd();
const walkthrough = fs.readFileSync(path.join(repo, 'examples/start/README.md'), 'utf8');
const canonicalStart = walkthrough.match(/```console\n([\s\S]*?)\n```/)[1].split('\n').filter(line => line.startsWith('$ ')).map(line => line.slice(2)).join('\n');
const sample = loadSample({ case: 'test/t/cases/agent_proxy.rb', conf: 'test/conf/conf.d/60-agent-proxy.conf', script: ['test/html/agent_proxy_route.rb'], compared: ['test/html/agent_proxy_route.expected'] }, repo, 'homepage interaction');
const canonicalSamples = new Set(sample.shown.map(item => item.text.replace(/\n$/, '')));
async function copyExact(page, button, expected) {
  assert.equal((await button.getAttribute('data-code')).replaceAll('\x7f', '\n'), expected, 'copy data differs from canonical source');
  await button.click();
  await page.waitForFunction(async expected => (await navigator.clipboard.readText()) === expected, expected);
}
async function openDisclosure(page, selector) {
  const summary = page.locator(`${selector} > summary`);
  assert.equal(await page.locator(selector).evaluate(el => el.open), false, `${selector} starts closed`);
  await page.mouse.move(0, 0);
  await summary.scrollIntoViewIfNeeded();
  const geometry = () => summary.evaluate(el => {
    const box = el.getBoundingClientRect();
    const style = getComputedStyle(el.parentElement);
    return { x: box.x, y: box.y, width: box.width, height: box.height,
      padding: style.padding, borderWidth: style.borderWidth };
  });
  const before = await geometry();
  await summary.hover();
  assert.deepEqual(await geometry(), before, `${selector}: hover moves the native disclosure hit target`);
  await page.mouse.move(0, 0);
  await summary.click();
  // Wait for the native details state, not an immediate string attribute read.
  // Do not set the property or retry a click to manufacture an open state.
  await page.waitForFunction(selector => document.querySelector(selector).open, selector);
  await summary.focus();
  await page.keyboard.press('Enter');
  await page.waitForFunction(selector => !document.querySelector(selector).open, selector);
  await summary.click();
  await page.waitForFunction(selector => document.querySelector(selector).open, selector);
}
const codeText = locator => locator.locator('.ec-line').allTextContents().then(lines => lines.join('\n'));
async function assertRoute(page, model) {
  assert.equal(await page.locator('.v3-flow').getAttribute('data-route'), model);
  assert.equal(await page.locator('.route-controls [aria-pressed="true"]').count(), 1);
  assert.equal(await page.locator(`[data-model="${model}"]`).getAttribute('aria-pressed'), 'true');
  // The request of the selected model is the one visible request block
  // (AgentFlow.astro); its last line is the JSON body with the model.
  assert.equal(await page.locator('[data-request]:visible').count(), 1);
  const request = (await codeText(page.locator(`[data-request="${model}"] pre`))).split('\n');
  assert.deepEqual(JSON.parse(request.at(-1)), { model: `mock-model-${model}` });
  assert.equal(await page.locator('.provider-node:visible').count(), 1);
  const provider = page.locator(`[data-provider="${model}"]`);
  assert.ok(await provider.isVisible());
  assert.equal(await provider.locator('code').first().textContent(), `local_api_${model}`);
  assert.equal(await provider.locator('.provider-credential').textContent(), `Authorization: Bearer local-upstream-${model}`);
  assert.equal(await page.locator('.route-result:visible').count(), 1);
  assert.deepEqual(JSON.parse(await codeText(page.locator(`[data-response="${model}"] pre`))), {
    upstream: model, model: `mock-model-${model}`, credential_replaced: true,
  });
  const mapping = page.locator('.route-source-all pre');
  assert.ok(await mapping.isVisible(), 'the complete mapping is visible without a disclosure');
  assert.equal(await codeText(mapping), canonicalMapping);
  // Exactly one mapping line is highlighted, and it is the selected model's
  // entry: the line of the other model keeps the background of the others.
  const lines = await mapping.locator('.ec-line').evaluateAll(elements => elements.map(line => ({
    text: line.textContent, background: getComputedStyle(line).backgroundColor,
  })));
  const plain = lines[0].background;
  const highlighted = lines.filter(line => line.background !== plain).map(line => line.text);
  assert.equal(highlighted.length, 1, `one mapping line is highlighted for model ${model}: ${JSON.stringify(highlighted)}`);
  assert.ok(highlighted[0].includes(`"mock-model-${model}" => ["local_api_${model}", "Bearer local-upstream-${model}"]`), `the highlighted mapping line is the entry of model ${model}: ${highlighted[0]}`);

}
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
        // Exclude Pagefind's unrelated lazy initialization from route traffic.
        await page.locator('#site__search .pagefind-ui__search-input').waitFor({ state: 'attached' });
        // Finish the badge image of the hero (the local stand-in) before
        // observing the demonstration's traffic. Do not
        // filter any request from the model/copy assertions.
        await page.waitForFunction(() => [...document.querySelectorAll('.project-quality img')].every(image => image.complete && image.naturalWidth > 0));
        await page.locator('.project-quality img').evaluateAll(images => Promise.all(images.map(image => image.decode())));
        await page.evaluate(() => scrollTo(0, 0));
        assert.deepEqual(await page.locator('.home-v3 a').evaluateAll(links => links.filter(a => /[→↓]\s*$/.test(a.textContent)).map(a => a.textContent)), [], 'links use layout, not trailing arrows');
        const peerSizes = await page.locator('.flow-title').evaluateAll(headings => headings.map(el => getComputedStyle(el).fontSize));
        assert.equal(peerSizes.length, 3);
        assert.equal(new Set(peerSizes).size, 1, 'peer diagram headings share the h3 role');
        const steps = await page.locator('.flow-step').evaluateAll(elements => elements.map(el => {
          const box = el.getBoundingClientRect();
          return { top: box.top, bottom: box.bottom, step: el.dataset.step };
        }));
        assert.deepEqual(steps.map(step => step.step), ['request', 'rule', 'response']);
        const widths = await page.locator('.v3-flow').evaluate(figure => {
          const available = figure.clientWidth;
          return [...figure.querySelectorAll(':scope > figcaption, :scope > .routing-workspace > .flow-step')].map(el => ({
            available, width: el.getBoundingClientRect().width, element: el.className || el.tagName,
          }));
        });
        assert.equal(widths.length, 4, 'the outer caption and three flow steps are measured');
        assert.ok(widths.every(({ available, width }) => Math.abs(available - width) <= 1), `prose measure must not leave unused diagram width: ${JSON.stringify(widths)}`);
        assert.ok(steps.every((step, i) => i === 0 || step.top >= steps[i - 1].bottom - 1), 'request, rule and response have an unambiguous reading order');
        assert.equal(await page.locator('.route-source-all details, details.route-source-all').count(), 0, 'do not hide the short mapping while retaining its column space');
        await assertRoute(page, 'a'); // useful selected state before any click
        assert.deepEqual(await page.locator('.route-controls button').allTextContents(), route === '/ja/' ? ['モデルA', 'モデルB'] : ['Model A', 'Model B'], 'reader-facing labels stay short; request/rule/result retain the exact identifiers');
        const choices = await page.locator('.route-controls button').evaluateAll(buttons => buttons.map(el => {
          const box = el.getBoundingClientRect();
          return { top: box.top, height: box.height, margin: getComputedStyle(el).margin };
        }));
        assert.ok(Math.abs(choices[0].top - choices[1].top) <= 1 && Math.abs(choices[0].height - choices[1].height) <= 1, 'model choices are peers with equal alignment and height');
        assert.ok(choices.every(choice => choice.margin === '0px'), 'Markdown sibling margins do not shift model buttons');
        const literal = await page.locator('.route-result:visible .code > span').evaluateAll(spans => {
          const value = spans.find(el => el.textContent === 'true');
          return value ? { height: value.getBoundingClientRect().height, line: parseFloat(getComputedStyle(value).lineHeight) } : null;
        });
        assert.ok(literal && literal.height <= literal.line + 1, 'the short JSON true literal stays readable on one line');
        const requests = [];
        page.on('request', r => requests.push(r.url()));
        for (const model of ['b', 'a', 'b']) {
          // Capture and pause the actual click-triggered CSS animation in the
          // same event turn, before awaited state assertions let 180 ms elapse.
          await page.evaluate(() => {
            document.querySelector('.route-controls').addEventListener('click', () => {
              const animations = document.getAnimations().filter(a => a.effect?.target?.matches('.route-pulse'));
              const failures = [];
              for (const animation of animations) {
                const timing = animation.effect.getTiming();
                const duration = Number(timing.duration);
                if (duration + timing.delay > 800 || timing.iterations !== 1) failures.push('motion is not finite');
                animation.pause();
                for (const fraction of [0, .1, .5, .99]) {
                  animation.currentTime = timing.delay + duration * fraction;
                  let opacity = 1;
                  for (let el = animation.effect.target; el; el = el.parentElement) opacity *= Number(getComputedStyle(el).opacity);
                  if (opacity < 1) failures.push({ fraction, opacity });
                }
                animation.finish();
              }
              const delays = animations.map(animation => animation.effect.getTiming().delay);
              window.__ngxRouteMotion = { count: animations.length, failures, delays };
            }, { once: true });
          });
          await page.locator(`[data-model="${model}"]`).click();
          const motion = await page.evaluate(() => window.__ngxRouteMotion);
          assert.equal(motion.count, reducedMotion === 'reduce' ? 0 : 3, 'capture the actual route animation, not an empty late sample');
          assert.deepEqual(motion.delays, reducedMotion === 'reduce' ? [] : [0, 180, 360], 'request, rule and response are emphasized in order');
          assert.deepEqual(motion.failures, [], `${route} ${width} ${colorScheme}: route motion fades text or does not finish`);
          await assertRoute(page, model);
          await page.waitForFunction(() => document.getAnimations().every(a => a.playState !== 'running'));
        }

        // Native buttons remain keyboard-operable; selection and focus are distinct.
        await page.locator('[data-model="a"]').focus();
        await page.keyboard.press('Space');
        await assertRoute(page, 'a');
        // WebKit's default setting moves Tab only between form controls and
        // elements with tabindex; Option-Tab (Alt) also reaches buttons, as in
        // check-focus.mjs. The key is held 60 ms.
        await page.keyboard.press(engine === webkit ? 'Alt+Tab' : 'Tab', { delay: 60 });
        assert.equal(await page.locator('[data-model="b"]').evaluate(el => document.activeElement === el), true);
        await page.keyboard.press('Enter');
        await assertRoute(page, 'b');
        {
          await page.locator('.route-response').scrollIntoViewIfNeeded();
          const relation = await page.evaluate(() => {
            const controls = document.querySelector('.route-controls').getBoundingClientRect();
            const result = document.querySelector('.route-response').getBoundingClientRect();
            const header = document.querySelector('header.header').getBoundingClientRect();
            return { controlsTop: controls.top, controlsBottom: controls.bottom, resultTop: result.top, resultBottom: result.bottom, headerBottom: header.bottom, viewport: innerHeight };
          });
          assert.ok(relation.controlsTop >= relation.headerBottom - 1, 'model controls must not hide under the header');
          assert.ok(relation.controlsBottom <= relation.resultTop + 1 && relation.resultBottom <= relation.viewport + 1, 'selection and response remain visible together');
        }
        assert.deepEqual(requests, [], 'illustration sent a network request');
        assert.ok(await page.locator('.route-source-all pre').isVisible());
        await openDisclosure(page, '.source-proof');
        await openDisclosure(page, '.sample-output');
        await openDisclosure(page, '.sample-config');
        for (const pre of await page.locator('.home-v3 pre:visible').all()) {
          assert.ok(await pre.evaluate(el => el.scrollWidth <= el.clientWidth + 1), `${route} ${width}: code requires horizontal scrolling`);
        }
        if (engine === chromium) {
          await copyExact(page, page.locator('.route-source-all .copy button'), canonicalMapping);
          await copyExact(page, page.locator('.v3-try .copy button').first(), canonicalStart);
          await copyExact(page, page.locator('.try-next .copy button'), `curl -K client.conf -d '{\"model\": \"mock-model-a\"}'`);
          for (const model of ['a', 'b']) {
            await page.locator(`[data-model="${model}"]`).click();
            await copyExact(page, page.locator(`[data-request="${model}"] .copy button`), `POST http://localhost:8080/v1/responses\nAuthorization: Bearer local-client\n\n{"model":"mock-model-${model}"}`);
            await copyExact(page, page.locator(`[data-response="${model}"] .copy button`), JSON.stringify({ upstream: model, model: `mock-model-${model}`, credential_replaced: true }, null, 2).replaceAll('": ', '":'));
          }
          for (const button of await page.locator('.sample .copy button').all()) {
            const expected = (await button.getAttribute('data-code')).replaceAll('\x7f', '\n');
            assert.ok(canonicalSamples.has(expected), 'integration sample copy differs from canonical source');
            await copyExact(page, button, expected);
          }
        }
        assert.deepEqual(requests, [], 'model changes and source copies sent a network request');
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
        await context.close(); count++;
      }
      for (const route of ['/', '/ja/']) {
        const context = await browser.newContext({ javaScriptEnabled: false, viewport: patternsFor(engine.name())[0] });
        const page = await context.newPage(); await page.goto(server.url + route);
        assert.equal(await page.locator('.route-controls').isVisible(), false);
        assert.equal(await page.locator('.provider-node:visible').getAttribute('data-provider'), 'a');
        assert.deepEqual(JSON.parse(await codeText(page.locator('.route-result:visible pre'))), { upstream: 'a', model: 'mock-model-a', credential_replaced: true });
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
        await context.close();
      }
    } catch (error) {
      console.error(`check-home-interaction state: ${lastState}`);
      if (lastPage && !lastPage.isClosed()) {
        const dir = path.join(site, 'build-screenshots/interaction');
        fs.mkdirSync(dir, { recursive: true });
        await lastPage.screenshot({ path: path.join(dir, 'failure.png'), fullPage: true, scale: 'css' }).catch(() => {});
        console.error(await lastPage.locator('details').evaluateAll(elements => elements.map(el => ({ class: el.className, open: el.open }))));
      }
      throw error;
    } finally { await browser.close(); }
  }
} finally { await server.close(); }
console.log(`check-home-interaction: ${count} Chromium/WebKit states; selected request/rule/upstream/response, keyboard, no-network, disclosure, wrapping and reduced-motion pass; real clipboard bytes checked in Chromium; static no-JS example checked in both engines`);

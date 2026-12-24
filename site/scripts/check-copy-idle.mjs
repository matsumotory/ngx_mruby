// Copy controls must be still before the reader interacts with them. In
// WebKit reported load-time animations and a non-token copy background.
// Record their targets/properties to check the initial-transition hypothesis.
// Check the idle transition contract as well as the actual load state; do
// not wait for animations to finish or disable motion in the test browser.
// After loading, copy feedback must leave the title, control and code in place.
// It reads the code blocks of the start page; check-home-interaction.mjs
// checks the copy buttons of the home pages.
import fs from 'node:fs';
import path from 'node:path';
import { chromium, webkit } from 'playwright';
import { serve } from './lib/serve.mjs';
import { patternsFor } from './lib/patterns.mjs';
import { themeColors } from './lib/tokens.mjs';

const site = path.resolve(new URL('..', import.meta.url).pathname);
const server = await serve(path.join(site, 'dist'));
const failures = [];
let states = 0;
let copies = 0;

// Document coordinates separate layout changes from scrolling to the control.
const copyGeometry = button => {
  const box = el => {
    const rect = el.getBoundingClientRect();
    return { x: rect.x + scrollX, y: rect.y + scrollY, width: rect.width, height: rect.height };
  };
  const frame = button.closest('.frame');
  const icon = getComputedStyle(button, '::after');
  const surface = button.firstElementChild;
  return {
    frame: box(frame), toolbar: box(frame.querySelector('.code-toolbar')),
    title: box(frame.querySelector('.title')), pre: box(frame.querySelector('pre')), button: box(button),
    icon: { width: parseFloat(icon.width), height: parseFloat(icon.height) },
    surface: box(surface),
  };
};
function unchanged(before, after, label) {
  for (const part of ['frame', 'toolbar', 'title', 'pre', 'button']) {
    for (const dimension of ['x', 'y', 'width', 'height']) {
      if (Math.abs(before[part][dimension] - after[part][dimension]) > 0.5) {
        failures.push(`${label}: ${part} ${dimension} changed from ${before[part][dimension]} to ${after[part][dimension]}`);
      }
    }
  }
}
async function checkFeedback(page, engine, label, enlarged) {
  const button = page.locator('.expressive-code .copy button').first();
  if (await button.count() !== 1) throw new Error(`${label}: no copy button to activate`);
  await button.scrollIntoViewIfNeeded();
  const before = await button.evaluate(copyGeometry);
  for (const dimension of ['width', 'height']) {
    if (before.button[dimension] < 43.5) failures.push(`${label}: copy hit area ${dimension} is ${before.button[dimension]}px, below 44px`);
    if (!(before.icon[dimension] > 0 && before.icon[dimension] <= 20)) failures.push(`${label}: copy glyph ${dimension} is ${before.icon[dimension]}px, expected a compact glyph no larger than 20px`);
    if (before.surface[dimension] > 32.5) failures.push(`${label}: visible copy surface ${dimension} is ${before.surface[dimension]}px, larger than 32px`);
  }
  const expected = await button.getAttribute('data-copied');
  if (!expected || !(await button.getAttribute('title'))?.trim()) throw new Error(`${label}: copy control has no accessible name or confirmation text`);
  const raw = (await button.getAttribute('data-code')).replaceAll('\x7f', '\n');
  const container = button.locator('..');
  const feedback = container.locator('[aria-live="polite"] .feedback');
  if (enlarged) {
    await button.focus();
    await page.keyboard.press('Enter');
  } else {
    await button.click();
  }
  // Both engines run the real copy handler. Chromium also reads the native
  // clipboard; WebKit's success feedback follows its native copy/fallback.
  if (engine === chromium) await page.waitForFunction(async value => (await navigator.clipboard.readText()) === value, raw);
  await feedback.waitFor({ state: 'visible', timeout: 5000 });
  await page.waitForFunction(el => getComputedStyle(el).opacity === '1', await feedback.elementHandle(), { timeout: 2000 });
  if (await feedback.textContent() !== expected) failures.push(`${label}: copy confirmation text differs from the localized status`);
  unchanged(before, await button.evaluate(copyGeometry), `${label} during feedback`);
  const status = await feedback.evaluate(el => {
    const box = el.getBoundingClientRect();
    return { left: box.left, right: box.right, top: box.top, bottom: box.bottom,
      overflow: el.scrollWidth > el.clientWidth + 1,
      pageOverflow: document.documentElement.scrollWidth > innerWidth,
      withinWidth: box.left >= 0 && box.right <= innerWidth };
  });
  if (!status.withinWidth || status.overflow || status.pageOverflow) failures.push(`${label}: confirmation is clipped or causes horizontal overflow: ${JSON.stringify(status)}`);
  copies++;
  await feedback.waitFor({ state: 'detached', timeout: 4000 });
  unchanged(before, await button.evaluate(copyGeometry), `${label} after feedback`);
}

try {
  for (const engine of [chromium, webkit]) {
    const browser = await engine.launch();
    try {
      for (const route of ['/start/', '/ja/start/']) for (const theme of ['light', 'dark']) for (const { width, height } of patternsFor(engine.name())) {
        const context = await browser.newContext({ viewport: { width, height }, colorScheme: theme, reducedMotion: 'no-preference', ...(engine === chromium ? { permissions: ['clipboard-read', 'clipboard-write'] } : {}) });
        try {
          const page = await context.newPage();
          await page.goto(server.url + route, { waitUntil: 'load' });
          const state = await page.evaluate(() => {
            const controls = [...document.querySelectorAll('.expressive-code .copy button')];
            const surfaces = controls.flatMap(button => [button, ...button.children]);
            return {
              count: controls.length,
              surfaces: surfaces.filter(el => el.getClientRects().length > 0).map(el => {
                const style = getComputedStyle(el);
                return { tag: el.tagName.toLowerCase(), transition: style.transitionProperty,
                  duration: style.transitionDuration, background: style.backgroundColor };
              }),
              running: document.getAnimations().filter(animation => animation.playState === 'running').map(animation => ({
                target: animation.effect?.target?.outerHTML?.slice(0, 180),
                property: animation.transitionProperty ?? animation.animationName,
              })),
            };
          });
          const label = `${engine.name()} ${route} ${theme} ${width}`;
          if (!state.count || !state.surfaces.length) failures.push(`${label}: no visible copy controls were checked`);
          const active = state.surfaces.filter(surface => surface.duration.split(',').some(value => parseFloat(value) !== 0) && surface.transition !== 'none');
          if (active.length) failures.push(`${label}: ${active.length} idle copy surfaces can animate before interaction: ${JSON.stringify(active[0])}`);
          if (state.running.length) failures.push(`${label}: animations running at load: ${JSON.stringify(state.running)}`);
          const tokens = new Set(Object.values(themeColors(theme)));
          for (const surface of state.surfaces) {
            const rgb = surface.background.match(/^rgba?\((\d+), (\d+), (\d+)(?:, ([\d.]+))?\)$/);
            if (!rgb) {
              failures.push(`${label}: idle ${surface.tag} background ${surface.background} is not an RGB token color`);
              continue;
            }
            const alpha = Number(rgb[4] ?? 1);
            if (alpha === 0) continue;
            if (alpha !== 1) failures.push(`${label}: idle ${surface.tag} background ${surface.background} is partially transparent`);
            const color = '#' + rgb.slice(1, 4).map(value => Number(value).toString(16).padStart(2, '0')).join('');
            if (!tokens.has(color)) failures.push(`${label}: idle ${surface.tag} background ${color} is not a theme token`);
          }
          states++;
          await page.evaluate(() => document.fonts.ready);
          for (const enlarged of [false, true]) {
            const feedbackLabel = `${label} text=${enlarged ? '200%' : '100%'}`;
            try {
              if (enlarged) await page.evaluate(() => {
                const root = document.documentElement;
                const original = parseFloat(getComputedStyle(root).fontSize);
                root.style.fontSize = `${original * 2}px`;
                if (Math.abs(parseFloat(getComputedStyle(root).fontSize) - original * 2) > 0.1) throw new Error('text did not enlarge to 200%');
              });
              await checkFeedback(page, engine, feedbackLabel, enlarged);
            } catch (error) {
              failures.push(`${feedbackLabel}: ${error.message}`);
              const out = path.join(site, 'build-screenshots/copy-feedback');
              fs.mkdirSync(out, { recursive: true });
              await page.screenshot({ path: path.join(out, `${engine.name()}-${route.startsWith('/ja/') ? 'ja' : 'en'}-${theme}-${enlarged ? '200' : '100'}.png`), scale: 'css' }).catch(() => {});
            }
          }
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
if (copies !== states * 2) failures.push(`activated ${copies} copy controls; expected ${states * 2} normal/enlarged states`);
for (const failure of failures) console.error(failure);
if (failures.length) {
  console.error(`check-copy-idle: ${failures.length} failures in ${states} load states`);
  process.exit(1);
}
console.log(`check-copy-idle: ${states} Chromium/WebKit load states; idle copy surfaces have no transitions or running animations, and use theme-token backgrounds; ${copies} real copy confirmations preserve layout at 100%/200% text with compact glyphs and 44px hit areas`);

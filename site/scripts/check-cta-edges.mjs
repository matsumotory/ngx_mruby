// The white button of the home pages is flat (site/DESIGN.md, "The world of
// the home page"): in the header, in a scene, in the ruby and on a card, its edge
// has the color of its face, with no gradient and no shadow, at rest, hover, keyboard
// focus and active. The check reads the pixels of the edge and of the face four
// CSS pixels inward, because computed styles alone miss an edge that is painted
// in another color.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import sharp from 'sharp';
import { chromium, webkit } from 'playwright';
import { serve } from './lib/serve.mjs';
import { PATTERNS } from './lib/patterns.mjs';

const site = path.resolve(new URL('..', import.meta.url).pathname);
let out = path.join(site, 'build-screenshots/cta'), dist = path.join(site, 'dist');
for (let i = 2; i < process.argv.length; i += 2) {
  const option = process.argv[i], value = process.argv[i + 1];
  assert.ok(value && ['--out', '--dist'].includes(option), 'usage: check-cta-edges.mjs [--dist DIR] [--out DIR]');
  if (option === '--out') out = path.resolve(value); else dist = path.resolve(value);
}
fs.mkdirSync(out, { recursive: true });
const server = await serve(dist);
const results = [], failures = [];
const luminance = rgb => rgb.map(v => v / 255).map(v => v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)
  .reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0);
const contrast = (a, b) => (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
async function edgeContrast(png, box, clip) {
  const { data, info: { width, height, channels } } = await sharp(png).removeAlpha().raw().toBuffer({ resolveWithObject: true });
  const scale = 2;
  assert.equal(width, clip.width * scale, 'capture keeps two device pixels per CSS pixel');
  assert.equal(height, clip.height * scale, 'capture keeps two device pixels per CSS pixel');
  const pixel = (x, y) => luminance([...data.subarray((y * width + x) * channels, (y * width + x) * channels + 3)]);
  const left = (box.x - clip.x) * scale, top = (box.y - clip.y) * scale;
  const right = left + box.width * scale, bottom = top + box.height * scale;
  // An edge of one CSS pixel spans two device pixels. These pixels lie wholly
  // inside it even when the CSS box is fractional. Compare with the face four
  // CSS pixels farther inward.
  // Chromium paints the box at whole CSS pixels, so a box that starts at half
  // a CSS pixel is painted from the next device pixel on: take the second of
  // the two device pixels at the top and at the left.
  const edge = { left: Math.floor(left) + 1, top: Math.floor(top) + 1, right: Math.floor(right) - 1, bottom: Math.floor(bottom) - 1 };
  return Object.fromEntries(['top', 'right', 'bottom', 'left'].map(side => {
    // The ends of the button are round: only their middle is at the edge of the box.
    const values = (['top', 'bottom'].includes(side) ? [0.3, 0.4, 0.5, 0.6, 0.7] : [0.47, 0.49, 0.5, 0.51, 0.53]).map(fraction => {
      const x = Math.floor(left + (right - left) * fraction), y = Math.floor(top + (bottom - top) * fraction);
      const pair = offset => side === 'top' ? [x, edge.top + offset] : side === 'bottom' ? [x, edge.bottom - offset]
        : side === 'left' ? [edge.left + offset, y] : [edge.right - offset, y];
      // The outermost pixel is a mixture with what is behind the button when it starts between two pixels. The next one
      // is still inside an edge of one CSS pixel.
      return contrast(pixel(...pair(1)), pixel(...pair(4 * scale)));
    });
    return [side, values.sort((a, b) => a - b)[2]];
  }));
}
try {
  for (const { engine, width, height } of PATTERNS) {
    const browser = await { chromium, webkit }[engine].launch();
    try {
      for (const lang of ['en', 'ja']) for (const colorScheme of ['light', 'dark']) {
        // The page of parts stands still. In the film, the picture behind a button changes after a scroll.
        const context = await browser.newContext({ viewport: { width, height }, colorScheme, deviceScaleFactor: 2, reducedMotion: 'reduce' });
        try {
          const page = await context.newPage();
          await page.goto(server.url + (lang === 'ja' ? '/ja/' : '/'));
          await page.evaluate(() => document.fonts.ready);
          for (const place of ['header', 'scene', 'ruby', 'card']) {
            if (place === 'card') await page.evaluate(() => document.getElementById('card-docs').showPopover());
            const control = page.locator({ header: '.home-header .pill', scene: '.scene-route .try', ruby: '.handover > .pill', card: '#card-docs .pill' }[place]);
            for (const state of ['rest', 'hover', 'focus', 'active']) {
              await page.mouse.move(0, 0);
              await control.evaluate(el => el.blur());
              await control.scrollIntoViewIfNeeded();
              if (state === 'hover' || state === 'active') await control.hover();
              if (state === 'focus') { await page.keyboard.press('Tab'); await control.focus(); }
              if (state === 'active') await page.mouse.down();
              try {
                const style = await control.evaluate(el => {
                  const s = getComputedStyle(el);
                  return { tag: el.tagName, type: el.type, text: el.textContent || el.value,
                    active: el.matches(':active'), focusVisible: el.matches(':focus-visible'),
                    backgroundImage: s.backgroundImage, boxShadow: s.boxShadow, fontSize: s.fontSize };
                });
                if (style.backgroundImage !== 'none') failures.push(`${engine}-${lang}-${colorScheme}-${place}-${state}: background-image ${style.backgroundImage.slice(0, 60)}`);
                if (style.boxShadow !== 'none') failures.push(`${engine}-${lang}-${colorScheme}-${place}-${state}: box-shadow ${style.boxShadow}`);
                if (state === 'active') assert.ok(style.active, 'pointer is holding the actual active state');
                if (state === 'focus') assert.ok(style.focusVisible, 'keyboard focus is visible');
                const name = `${engine}-${lang}-${colorScheme}-${place}-${state}`;
                const box = await control.evaluate(el => {
                  const r = el.getBoundingClientRect();
                  return { x: r.x, y: r.y, width: r.width, height: r.height };
                });
                const clip = { x: Math.floor(box.x), y: Math.floor(box.y),
                  width: Math.ceil(box.x + box.width) - Math.floor(box.x), height: Math.ceil(box.y + box.height) - Math.floor(box.y) };
                const png = await page.screenshot({ path: path.join(out, `${name}.png`), clip, scale: 'device' });
                const edges = await edgeContrast(png, box, clip);
                results.push({ name, ...style, edges });
                // A flat button: the edge is the face's paint. 1.1 leaves room
                // for antialiasing, not for a rim of another color.
                for (const [side, ratio] of Object.entries(edges)) if (ratio > 1.1) failures.push(`${name}: ${side} edge/face contrast ${ratio.toFixed(2)} > 1.1: a painted rim`);
              } finally {
                if (state === 'active') { await page.mouse.move(0, 0); await page.mouse.up(); }
              }
            }
          }
        } finally { await context.close(); }
      }
    } finally { await browser.close(); }
  }
} finally {
  await server.close();
  fs.writeFileSync(path.join(out, 'measurements.json'), JSON.stringify({ results, failures }, null, 2) + '\n');
}
for (const failure of failures) console.error(failure);
assert.equal(failures.length, 0, 'a white button is not flat');
console.log(`check-cta-edges: ${results.length} states of the white button in the header, in a scene, in the ruby and on a card, Chromium/WebKit, EN/JA, light/dark; its edge in the color of its face, no gradient and no shadow at rest, hover, keyboard focus and active`);

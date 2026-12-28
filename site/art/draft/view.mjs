// Looks at the draft: node site/art/draft/view.mjs, from anywhere, after files.mjs.
//
//   serve [PORT]                             serves it on this machine (4322)
//   shot OUT.jpg WIDTH HEIGHT DPR NAME...    the page at some shots beside each other. NAME@MS waits so long, to see the middle of a change
//   frames WIDTH HEIGHT DPR                  lets it go by itself to its end, and says how evenly the frames come
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { chromium } from 'playwright';
import sharp from 'sharp';

const [what = 'serve', ...rest] = process.argv.slice(2), root = path.dirname(new URL(import.meta.url).pathname), TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.avif': 'image/avif', '.webp': 'image/webp' };
const server = http.createServer((request, response) => {
  const file = path.join(root, path.normalize(decodeURIComponent(request.url.split('?')[0])).replace(/\/$/, '/index.html'));
  if (!file.startsWith(root) || !fs.existsSync(file)) return response.writeHead(404).end();
  response.writeHead(200, { 'content-type': TYPES[path.extname(file)] ?? 'application/octet-stream' });
  return fs.createReadStream(file).pipe(response);
});
await new Promise((resolve) => { server.listen(what === 'serve' ? Number(rest[0] ?? 4322) : 0, '127.0.0.1', resolve); });
const url = `http://127.0.0.1:${server.address().port}/`;
if (what === 'serve') console.log(url);
else {
  const [out, width, height, dpr, ...names] = what === 'shot' ? rest : [null, ...rest], isPhone = width < 700;
  const browser = await chromium.launch({ args: process.platform === 'darwin' ? ['--use-angle=metal'] : ['--enable-gpu', '--ignore-gpu-blocklist'] });
  const page = await browser.newPage({ viewport: { width: Number(width), height: Number(height) }, deviceScaleFactor: Number(dpr), isMobile: isPhone, hasTouch: isPhone }), pictures = [];
  page.on('pageerror', (error) => console.log('error:', error.message));
  await page.goto(url);
  await page.waitForTimeout(1800);
  if (what === 'frames') {
    await page.click('#run');
    const gaps = [], seconds = await page.evaluate(() => window.way.SHOTS.reduce((sum, { seconds: own }) => sum + own, 0));
    for (let i = 0; i < seconds / 2; i++) {
      await page.waitForTimeout(2000);
      gaps.push(...await page.evaluate(() => window.way.gaps.splice(0)));
    }
    console.log(`${gaps.length} frames, the longest ${Math.max(...gaps).toFixed(0)} ms, ${gaps.filter((gap) => gap > 25).length} later than 25 ms; ${await page.textContent('#note')}`);
  } else {
    for (const [name, wait = 1700] of names.map((one) => one.split('@'))) {
      await page.evaluate((own) => { const { SHOTS, starts, H } = window.way, i = SHOTS.findIndex((shot) => shot.name === own); scrollTo(0, (starts[i] + SHOTS[i].windows * 0.45) * H()); }, name);
      await page.waitForTimeout(Number(wait));
      pictures.push(await sharp(await page.screenshot()).resize({ height: 420 }).toBuffer());
    }
    const each = (await sharp(pictures[0]).metadata()).width + 8;
    await sharp({ create: { width: each * Math.min(3, pictures.length), height: 428 * Math.ceil(pictures.length / 3), channels: 3, background: '#777' } })
      .composite(pictures.map((input, i) => ({ input, left: (i % 3) * each, top: Math.floor(i / 3) * 428 }))).jpeg({ quality: 84 }).toFile(out);
  }
  await browser.close();
  server.close();
}

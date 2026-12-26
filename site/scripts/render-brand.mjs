// Render the public sharing images (site/DESIGN.md, "Sharing and README
// identity"). The one of the 3.x pages is the first act of the home page: its
// photograph, its title and the logo of the header, set as they are there. The
// one of the 2.x pages has the flat C mark, the light palette of tokens.css
// and the faces of the site: Schibsted Grotesk for text, Geist Mono for the
// wordmark.
//   node scripts/render-brand.mjs          # the card of the 2.x pages
//   node scripts/render-brand.mjs --v3     # the card of the 3.x pages
// Run manually after npm ci and the Playwright Chromium install; no network
// is used. The PNG is committed, so that the build runs offline.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';
import sharp from 'sharp';
import { HOME } from '../src/home-page/text.mjs';
import { titleLine } from '../src/home-page/typeset.mjs';
import { SHARE_IMAGE as STABLE_IMAGE, V3_SHARE_IMAGE } from './lib/brand.mjs';
import { themeColors } from './lib/tokens.mjs';

const v3 = process.argv.includes('--v3');
const SHARE_IMAGE = v3 ? V3_SHARE_IMAGE : STABLE_IMAGE;
const site = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const c = themeColors(v3 ? 'home' : 'light');
const bytes = (file) => fs.readFileSync(path.join(site, file));
const data = (buf, mime) => `data:${mime};base64,${buf.toString('base64')}`;
// The flat mark of the header, in the accent: the one accent of the card.
const mark = data(Buffer.from(bytes('public/brand/ngx-mruby-black.svg').toString('utf8').replaceAll('#000000', c['--color-accent'])), 'image/svg+xml');
const sans = data(bytes('node_modules/@fontsource-variable/schibsted-grotesk/files/schibsted-grotesk-latin-wght-normal.woff2'), 'font/woff2');
const mono = data(bytes('node_modules/@fontsource-variable/geist-mono/files/geist-mono-latin-wght-normal.woff2'), 'font/woff2');
const stable = () => `<!doctype html><html lang="en"><meta charset="utf-8"><style>
@font-face{font-family:Sans;src:url('${sans}');font-weight:100 900}
@font-face{font-family:Mono;src:url('${mono}');font-weight:100 900}
*{box-sizing:border-box}
body{margin:0;width:1200px;height:630px;background:${c['--color-bg-primary']};color:${c['--color-text-primary']};font-family:Sans,sans-serif}
main{height:630px;padding:96px;display:grid;grid-template-columns:200px 1fr;column-gap:64px;align-items:center}
img{width:200px;height:200px}
h1{font-family:Mono,monospace;font-weight:600;font-size:72px;line-height:1.1;margin:0}
.lead{font-size:48px;font-weight:700;line-height:1.2;margin:48px 0 0}
.sub{font-size:32px;line-height:1.4;color:${c['--color-text-muted']};margin:16px 0 0}
</style><main><img src="${mark}" alt=""><div><h1>ngx_mruby</h1><p class="lead">Ruby inside nginx.</p><p class="sub">HTTP and stream.</p></div></main></html>`;
/**
 * The first act in a window of 1200 by 630. As on the page (home.css), the
 * photograph covers the window with its red light on a line of its own, here at
 * 68% of the width, so that the title has more room beside the engine.
 */
const firstAct = () => {
  const photograph = data(bytes('src/home-page/stills/see-pc-midnight-2880.avif'), 'image/avif');
  const white = data(bytes('public/brand/ngx-mruby-white.svg'), 'image/svg+xml');
  const words = data(bytes('src/home-page/fonts/zen-kaku-gothic-new-500.woff2'), 'font/woff2');
  return `<!doctype html><html lang="en"><meta charset="utf-8"><style>
@font-face{font-family:Words;src:url('${words}');font-weight:500}
@font-face{font-family:Mono;src:url('${mono}');font-weight:100 900}
*{box-sizing:border-box;margin:0}
body{position:relative;width:1200px;height:630px;overflow:hidden;background:${c['--color-bg-primary']};color:${c['--color-text-primary']};font:500 64px/1.28 Words}
.photograph{position:absolute;left:68%;top:0;width:1344px;height:630px;margin-left:calc(1344px * -0.62)}
.logo{position:absolute;left:64px;top:52px;display:flex;align-items:center;gap:14px;font:600 32px/1 Mono}
.logo img{width:52px;height:52px}
h1{position:absolute;left:64px;bottom:104px;font:inherit}
h1 .phrase{display:block;margin-left:calc(var(--set-in) * -1em)}
p{position:absolute;left:64px;bottom:52px;color:${c['--color-text-muted']};font-size:26px}
</style><img class="photograph" src="${photograph}" alt=""><div class="logo"><img src="${white}" alt="">ngx_mruby</div><h1>${HOME.en.title.map((line) => titleLine(line, 'en')).join('')}</h1><p>v3, in development</p></html>`;
};
const html = v3 ? firstAct() : stable();
const browser = await chromium.launch();
try {
  const page = await browser.newPage({ viewport: { width: SHARE_IMAGE.width, height: SHARE_IMAGE.height }, deviceScaleFactor: 1 });
  await page.route('**/*', (route) => route.request().url().startsWith('data:') ? route.continue() : route.abort());
  await page.setContent(html);
  await page.evaluate(async () => { await document.fonts.ready; await Promise.all([...document.images].map((i) => i.decode())); });
  const out = path.join(site, 'public', SHARE_IMAGE.file);
  // The photograph needs more bytes than a drawing. 256 colors of its own are enough for it.
  const shot = await page.screenshot();
  fs.writeFileSync(out, v3 ? await sharp(shot).png({ palette: true, colours: 256, dither: 1, effort: 10 }).toBuffer() : shot);
  console.log(`Rendered ${path.relative(site, out)} (${SHARE_IMAGE.width} x ${SHARE_IMAGE.height})`);
} finally {
  await browser.close();
}

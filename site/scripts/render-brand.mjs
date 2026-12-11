// Render the public sharing image (site/DESIGN.md, "Sharing and README identity": sharing
// card) from the flat C mark, the light palette of tokens.css and the faces
// of the site: Schibsted Grotesk for text, Geist Mono for the wordmark. No
// gradient, shadow or metallic mark.
//   node scripts/render-brand.mjs          # the card of the 2.x pages
//   node scripts/render-brand.mjs --v3     # the card of the 3.x pages
// Run manually after npm ci and the Playwright Chromium install; no network
// is used. The PNG is committed, so that the build runs offline.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';
import { SHARE_IMAGE as STABLE_IMAGE, V3_SHARE_IMAGE } from './lib/brand.mjs';
import { themeColors } from './lib/tokens.mjs';

const v3 = process.argv.includes('--v3');
const SHARE_IMAGE = v3 ? V3_SHARE_IMAGE : STABLE_IMAGE;
const site = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const c = themeColors('light');
const bytes = (file) => fs.readFileSync(path.join(site, file));
const data = (buf, mime) => `data:${mime};base64,${buf.toString('base64')}`;
// The flat mark of the header, in the accent: the one accent of the card.
const mark = data(Buffer.from(bytes('public/brand/ngx-mruby-black.svg').toString('utf8').replaceAll('#000000', c['--color-accent'])), 'image/svg+xml');
const sans = data(bytes('node_modules/@fontsource-variable/schibsted-grotesk/files/schibsted-grotesk-latin-wght-normal.woff2'), 'font/woff2');
const mono = data(bytes('node_modules/@fontsource-variable/geist-mono/files/geist-mono-latin-wght-normal.woff2'), 'font/woff2');
const lines = v3
  ? { title: 'ngx_mruby 3.x', state: 'In development', lead: 'Model API routing in nginx.', sub: 'Rules in Ruby. Keys at your proxy.' }
  : { title: 'ngx_mruby', state: '', lead: 'Ruby inside nginx.', sub: 'HTTP and stream.' };
const html = `<!doctype html><html lang="en"><meta charset="utf-8"><style>
@font-face{font-family:Sans;src:url('${sans}');font-weight:100 900}
@font-face{font-family:Mono;src:url('${mono}');font-weight:100 900}
*{box-sizing:border-box}
body{margin:0;width:1200px;height:630px;background:${c['--color-bg-primary']};color:${c['--color-text-primary']};font-family:Sans,sans-serif}
main{height:630px;padding:96px;display:grid;grid-template-columns:200px 1fr;column-gap:64px;align-items:center}
img{width:200px;height:200px}
h1{font-family:Mono,monospace;font-weight:600;font-size:72px;line-height:1.1;margin:0}
.state{font-size:32px;color:${c['--color-text-muted']};margin:8px 0 0}
.lead{font-size:48px;font-weight:700;line-height:1.2;margin:48px 0 0}
.sub{font-size:32px;line-height:1.4;color:${c['--color-text-muted']};margin:16px 0 0}
</style><main><img src="${mark}" alt=""><div><h1>${lines.title}</h1>${lines.state ? `<p class="state">${lines.state}</p>` : ''}<p class="lead">${lines.lead}</p><p class="sub">${lines.sub}</p></div></main></html>`;
const browser = await chromium.launch();
try {
  const page = await browser.newPage({ viewport: { width: SHARE_IMAGE.width, height: SHARE_IMAGE.height }, deviceScaleFactor: 1 });
  await page.route('**/*', (route) => route.request().url().startsWith('data:') ? route.continue() : route.abort());
  await page.setContent(html);
  await page.evaluate(async () => { await document.fonts.ready; await Promise.all([...document.images].map((i) => i.decode())); });
  const out = path.join(site, 'public', SHARE_IMAGE.file);
  await page.screenshot({ path: out });
  console.log(`Rendered ${path.relative(site, out)} (${SHARE_IMAGE.width} x ${SHARE_IMAGE.height})`);
} finally {
  await browser.close();
}

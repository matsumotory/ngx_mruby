// Desktop and mobile screenshots of the home page and reader destinations
// ("The site" in AGENTS.md). The 2000px desktop view records the
// wide-screen composition while the layout checks keep their own patterns.
//
//   node scripts/screenshots.mjs [--dist DIR] [--out DIR]
//
// Reads dist/ and writes first-screen and full-page images under pages/,
// closer views under review/, and their index.md. Images stay in the
// evidence directory and are never committed.
import fs from 'node:fs';
import path from 'node:path';
import { chromium, webkit } from 'playwright';
import { serve } from './lib/serve.mjs';
import { PC, PHONE } from './lib/patterns.mjs';
import { serveBadgeFixture } from './lib/project-badges.mjs';
import { loadPictures } from './lib/home-stills.mjs';

const SITE = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');

const PAGES = [
  { id: 'home', path: { en: '/', ja: '/ja/' } },
  { id: 'install', path: { en: '/guides/install/', ja: '/ja/guides/install/' } },
  { id: 'agent-proxy', path: { en: '/guides/agent-proxy/', ja: '/ja/guides/agent-proxy/' } },
  { id: 'request-phases', path: { en: '/concepts/request-phases/', ja: '/ja/concepts/request-phases/' } },
  { id: 'directives', path: { en: '/reference/directives/', ja: '/ja/reference/directives/' } },
  { id: 'rate-limit', path: { en: '/guides/rate-limit/', ja: '/ja/guides/rate-limit/' } },
  { id: 'start', path: { en: '/start/', ja: '/ja/start/' } },
  { id: 'docs', path: { en: '/docs/', ja: '/ja/docs/' } },
  { id: 'v2-entry', path: { en: '/v2/', ja: '/v2/ja/' } },
];
const VIEWPORTS = [
  { engine: 'chromium', width: PC.width, height: PC.height },
  { engine: 'webkit', width: PHONE.width, height: 874 },
  { engine: 'chromium', width: 2000, height: 1100, wide: true },
];

function args() {
  const a = process.argv.slice(2);
  const out = { dist: path.join(SITE, 'dist'), out: path.join(SITE, 'build-screenshots') };
  for (let i = 0; i < a.length; i++) {
    if (a[i] === '--dist') out.dist = path.resolve(a[++i]);
    else if (a[i] === '--out') out.out = path.resolve(a[++i]);
    else throw new Error(`unknown argument ${a[i]}`);
  }
  return out;
}

async function main() {
  const opt = args();
  if (!fs.existsSync(path.join(opt.dist, 'index.html'))) throw new Error(`${opt.dist} has no index.html: run npm run build first`);
  const server = await serve(opt.dist);
  const pagesDir = path.join(opt.out, 'pages');
  const reviewDir = path.join(opt.out, 'review');
  fs.mkdirSync(pagesDir, { recursive: true });
  fs.mkdirSync(reviewDir, { recursive: true });
  const files = [];
  const failures = [];

  try {
    for (const [engine, driver] of Object.entries({ chromium, webkit })) {
      const browser = await driver.launch();
      try {
        for (const { width, height, wide } of VIEWPORTS.filter((size) => size.engine === engine)) {
          const viewport = { width, height };
          const deviceScaleFactor = width < 640 ? 2 : 1;
          for (const page of PAGES.filter((entry) => !wide || ['home', 'install', 'agent-proxy'].includes(entry.id))) {
            for (const lang of ['en', 'ja']) for (const colorScheme of ['light', 'dark']) {
              const base = `${engine}-${page.id}-${lang}-${colorScheme}-${width}x${height}`;
              const context = await browser.newContext({ viewport, colorScheme, deviceScaleFactor, reducedMotion: 'reduce' });
              try {
                await serveBadgeFixture(context);
                const tab = await context.newPage();
                const response = await tab.goto(server.url + page.path[lang], { waitUntil: 'load' });
                if (!response?.ok()) throw new Error(`${page.path[lang]} responds ${response?.status()}`);
                await tab.evaluate(() => document.fonts.ready);
                if (page.id === 'home') await loadPictures(tab);
                const take = async (dir, name, options = {}) => {
                  const file = path.join(dir, `${base}-${name}.png`);
                  await tab.screenshot({ ...options, path: file });
                  files.push(path.relative(opt.out, file));
                };
                await take(pagesDir, 'first');
                // Keep long reference pages within the browser's image limit.
                const pageHeight = await tab.evaluate(() => document.documentElement.scrollHeight);
                const scale = pageHeight * deviceScaleFactor > 32000 ? 'css' : 'device';
                if (pageHeight <= 32000) {
                  await take(pagesDir, 'full', { fullPage: true, scale });
                } else {
                  const partHeight = 16000;
                  const parts = Math.ceil(pageHeight / partHeight);
                  for (let part = 0; part < parts; part++) {
                    const y = part * partHeight;
                    const height = Math.min(partHeight, pageHeight - y);
                    await take(pagesDir, `part-${part + 1}-of-${parts}-y${y}-${y + height}`, {
                      fullPage: true, scale: 'css', clip: { x: 0, y, width, height },
                    });
                  }
                }
                if (page.id === 'home') {
                  // The three acts, and the two seams between them with half
                  // a screen of each side
                  const clips = await tab.evaluate(() => {
                    const at = (q) => { const { top, bottom } = document.querySelector(q).getBoundingClientRect(); return { top: top + scrollY, bottom: bottom + scrollY }; };
                    const see = at('.see'), route = at('.scene-route'), tools = at('.scene-tools'), hand = at('.hand'), half = innerHeight / 2;
                    return Object.entries({
                      'act-1': [see.top, see.bottom], 'seam-1': [route.top - half, route.top + half], 'act-2': [route.top, tools.bottom],
                      'seam-2': [hand.top - half, hand.top + half], 'act-3': [hand.top, hand.bottom],
                    }).map(([name, [top, bottom]]) => [name, { x: 0, y: Math.floor(top), width: innerWidth, height: Math.ceil(bottom - top) }]);
                  });
                  for (const [name, clip] of clips) await take(reviewDir, name, { fullPage: true, clip });
                  // The menu, as the tube and one of the asks below it open it
                  for (const [name, press] of [['menu', '.home-actions > .tube'], ['menu-ask', '.chips [data-ask="docker"]']]) {
                    await tab.locator(press).click();
                    await tab.waitForFunction(() => [...document.querySelectorAll('.lid img')].every((image) => image.complete && image.naturalWidth));
                    await take(reviewDir, name);
                    await tab.keyboard.press('Escape');
                    await tab.waitForFunction(() => !document.querySelector('header.header').inert);
                  }
                  const footer = path.join(reviewDir, `${base}-footer.png`);
                  await tab.locator('.site-footer').screenshot({ path: footer });
                  files.push(path.relative(opt.out, footer));
                }
                if (page.id === 'request-phases') {
                  const figure = path.join(reviewDir, `${base}-diagram.png`);
                  await tab.locator('figure.diagram').screenshot({ path: figure });
                  files.push(path.relative(opt.out, figure));
                }
              } catch (error) {
                failures.push(`${base}: ${error.message.split('\n')[0]}`);
              } finally {
                await context.close();
              }
            }
          }
        }
      } finally {
        await browser.close();
      }
    }
  } finally {
    await server.close();
  }

  const lines = [
    '# Site screenshots',
    '',
    'Chromium 1440×900 and WebKit 402×874 for the home page and reader destinations.',
    'Chromium 2000×1100 also records the home page, installation guide and model API proxy guide. Each view is captured in English and Japanese, in light and dark.',
    '',
    '## Contextual review',
    '',
    ...files.filter((file) => file.startsWith('review/')).sort().map((file) => `- ${file}`),
    '',
    '## First screen and complete page coverage',
    '',
    'Pages taller than 32000 CSS px are split into numbered parts. Their filenames give the covered y-coordinate range; together the parts cover the page through its footer.',
    '',
    ...files.filter((file) => file.startsWith('pages/')).sort().map((file) => `- ${file}`),
  ];
  fs.writeFileSync(path.join(opt.out, 'index.md'), `${lines.join('\n')}\n`);
  for (const f of failures) console.log(`screenshots: failed: ${f}`);
  console.log(`screenshots: ${files.length} screenshots in ${opt.out}`);
  if (failures.length) process.exitCode = 1;
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});

// Desktop and mobile screenshots of the home page and reader destinations
// ("The site" in AGENTS.md). The 2000px desktop view records the
// wide-screen composition while the layout checks keep their own patterns.
// The home page is taken with its parts below each other, and on a graphics
// processor also as the film, at the start, before and after of each scene,
// between them and at the end.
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
import { lightsAreOn } from './lib/home-film.mjs';
import { WINDOWS, scroll } from '../src/home-page/film/plan.js';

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

// The film: the start, where a request goes in, each scene before and after its answer, and with its button, the ways
// between them, the name, and the end
const FILM = [0, 7, 14.8, 28.2, 43.2, 47, 57.2, 66.6, 72, 82, 87.2, 95.6, 103.8, 110.6, 120];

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
  let hasFilm = false;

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
                  // Every part of the page, from edge to edge
                  const clips = await tab.evaluate(() => [...document.querySelectorAll('.part')].filter((part) => part.checkVisibility()).map((part) => {
                    const { top, height } = part.getBoundingClientRect();
                    return [part.dataset.words, { x: 0, y: Math.floor(top + scrollY), width: innerWidth, height: Math.ceil(height) }];
                  }));
                  for (const [name, clip] of clips) await take(reviewDir, name, { fullPage: true, clip });
                  // What a reader sees after a press: the card with the text, and the list of what else one can ask for
                  for (const [name, press, sheet] of [['card', '.home-header .pill', 'docker'], ['list', '.more .link', 'others']]) {
                    await tab.evaluate((button) => document.querySelector(button).click(), press);
                    await tab.waitForFunction((id) => document.querySelector(`#card-${id}:popover-open`), sheet);
                    await take(reviewDir, name);
                  }
                  await tab.keyboard.press('Escape');
                  await tab.waitForFunction(() => !document.querySelector('.card:popover-open'));
                  const footer = path.join(reviewDir, `${base}-footer.png`);
                  await tab.locator('.home-footer').screenshot({ path: footer });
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
    // The film, which has one palette, so that the theme changes nothing
    const browser = await chromium.launch({ args: process.platform === 'darwin' ? ['--use-angle=metal'] : ['--enable-gpu', '--ignore-gpu-blocklist'] });
    try {
      for (const [width, height] of [[PC.width, PC.height], [PHONE.width, 874]]) for (const lang of ['en', 'ja']) {
        const context = await browser.newContext({ viewport: { width, height }, deviceScaleFactor: width < 640 ? 2 : 1 });
        try {
          const tab = await context.newPage();
          await tab.goto(`${server.url}${lang === 'ja' ? '/ja/' : '/'}`);
          await lightsAreOn(tab);
          await tab.evaluate(() => { dispatchEvent(new Event('wheel')); });
          hasFilm = await tab.waitForFunction(() => (!('film' in document.documentElement.dataset) ? 'parts' : ['full', 'sharp'].includes(window.ngxHome.film?.shown) && 'film'), null, { timeout: 30_000 }).then((found) => found.jsonValue()) === 'film';
          if (!hasFilm) break;
          for (const time of FILM) {
            await tab.evaluate((top) => scrollTo({ top, behavior: 'instant' }), Math.min(WINDOWS, scroll.inverse(time)) * height);
            await tab.waitForFunction((at) => Math.abs(Number(document.documentElement.dataset.time) - at) < 0.6 && ['full', 'sharp'].includes(window.ngxHome.film.shown), time, { timeout: 30_000 });
            await tab.waitForTimeout(900); // The sharp picture comes over the one of the film.
            const file = path.join(reviewDir, `film-${lang}-${width}x${height}-${String(Math.round(time * 100)).padStart(5, '0')}.png`);
            await tab.screenshot({ path: file });
            files.push(path.relative(opt.out, file));
          }
        } catch (error) {
          failures.push(`the film of ${lang} at ${width}x${height}: ${error.message.split('\n')[0]}`);
        } finally {
          await context.close();
        }
      }
    } finally {
      await browser.close();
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
    hasFilm ? 'The film of the home page has the time in its name, from 0 to 120.' : 'There was no graphics processor, so the film of the home page is missing here.',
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

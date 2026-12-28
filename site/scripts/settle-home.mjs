// Puts what the first screen of the home pages needs into their HTML. A server that has not sent a file for some time
// takes 0.3 seconds for each, and a browser learns of a file only from the one before it. So
//   - the styles of the page stand in it: the first paint needs no other file;
//   - head.js has the addresses of the scripts of the film for each form, and asks for them at once.
//
// `npm run build` runs it on dist/ after `astro build`. The 2.x pages have no such home page.
//
//   node scripts/settle-home.mjs [--dist DIR]
import fs from 'node:fs';
import path from 'node:path';
import { SITE_VERSION, distDir } from './lib/site.mjs';

const argv = process.argv.slice(2), dist = argv[0] === '--dist' && argv[1] ? path.resolve(argv[1]) : distDir;
const read = (href) => fs.readFileSync(path.join(dist, href), 'utf8');
const PAGES = SITE_VERSION === 2 ? [] : ['index.html', 'ja/index.html'], NOTHING = 'const MODULES={}';
const STATIC = /(?:from|import)\s*["'](\.[^"']+\.js)["']/g, LATER = /import\([`"'](\.[^`"']+\.js)[`"']/g;
const namesIn = (href, pattern) => [...read(href).matchAll(pattern)].map(([, name]) => path.posix.join(path.posix.dirname(href), name));

/** The scripts of the film that a window of this form needs, with those that they import */
function modulesOf(html, form) {
  const entries = [...html.matchAll(/<script\b[^>]*type="module"[^>]*src="([^"]+)"/g)].map(([, src]) => src), found = new Set();
  const take = (href) => {
    if (found.has(href)) return;
    found.add(href);
    namesIn(href, STATIC).forEach(take);
  };
  for (const film of entries.flatMap((entry) => namesIn(entry, LATER)).filter((name) => /\/film\.[^/]*$/.test(name))) {
    take(film);
    namesIn(film, LATER).filter((name) => name.includes(`/files-${form}.`)).forEach(take);
  }
  if (found.size < 2) throw new Error(`the build has no script of the film for ${form}`);
  return [...found];
}

for (const page of PAGES) {
  const file = path.join(dist, page);
  let html = fs.readFileSync(file, 'utf8'), sheets = 0;
  html = html.replace(/<link\b[^>]*\brel="stylesheet"[^>]*>/g, (link) => {
    if (/\bmedia="print"/.test(link)) return link;
    const href = /\bhref="([^"]+)"/.exec(link)[1], css = read(href).trim();
    if (/<\/style/i.test(css)) throw new Error(`${href} would end the style element`);
    sheets++;
    return `<style data-from="${href}">${css}</style>`;
  });
  if (!sheets || html.split(NOTHING).length !== 2) throw new Error(`${page} is not as src/home-page/HomePage.astro makes it, or this script has run before`);
  html = html.replace(NOTHING, () => `const MODULES=${JSON.stringify(Object.fromEntries(['pc', 'phone'].map((form) => [form, modulesOf(html, form)])))}`);
  fs.writeFileSync(file, html);
}
console.log(`settle-home: ok; ${PAGES.length} home pages have their styles and the addresses of the film in their HTML`);

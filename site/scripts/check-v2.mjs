// Checks of the v2 pages (site/README.md, "Versions and languages") on the
// built site with the v2 pages of scripts/build-v2.mjs in dist/v2/:
//
// - every page of generated/pages-v2.json is built under /v2/, and every
//   HTML file under /v2/ is a page of the v2 build (its canonical URL is
//   under https://ngx.mruby.org/v2/);
// - every v2 page carries the v2 banner of "Versions and languages" in site/README.md (data-banner="v2"), in
//   the language of the page, with its link to the v3 documentation; no
//   v3 page carries it;
// - until the v3.0.0 tag exists, every v3 page (fallback and 404
//   included) has one localized development banner linking to v2 docs,
//   before its title and before any separate unreleased-note banner;
//   v2 pages never carry it, and it disappears after the stable tag. The
//   home pages have the band of versions in its place, and no other page
//   has that band;
// - the banner of a release that is not out yet (site/README.md, "Versions and languages",
//   data-banner="unreleased"): a v3 page of the release notes
//   (/releases/vX.Y.Z/ and /ja/releases/vX.Y.Z/) carries it when the git
//   tags do not have the version, with its exact sentence in the language
//   of the page, the link to the GitHub release of the newest stable tag
//   (its notes may not be in this tree yet) and, when the version has a
//   pre-release, to that of the newest one; no other page, of v3 or v2,
//   carries it;
// - the sidebar of every page, of v3 and v2, lists the release notes of
//   its version and language once each, from the newest version to the
//   oldest, after the other pages of the group; and the previous and next
//   links of each page of the release notes lead to its neighbors there;
// - in Chromium at 1440 by 900 px, the row of the current page is inside
//   the visible part of the sidebar when a page opens, and the sidebar is
//   not scrolled when the row is visible without it: on the newest and the
//   oldest release notes and two pages near the top of the sidebar, of both
//   versions and languages; and on the phone pattern (402 by 664 px in
//   WebKit), the same row is in view once the menu button opens the menu;
// - the guides of the sidebar follow the order of the first links to them
//   in the documentation index of their version and language, the guides
//   that it does not link after them, and the English and the Japanese
//   sidebar of a version list them in the same order;
// - the version link of the footer (site/DESIGN.md, "Components and interactions") leads from each v3 page to /v2/
//   (/v2/ja/ from Japanese pages), and from each v2 page to /docs/
//   (/ja/docs/); the language link of each v2 page leads to the same
//   path under the other language's prefix within /v2/;
// - v2 and v3 search results do not mix: in Chromium, with the built site
//   served over HTTP, the search of a v3 page and of a v2 page, in English
//   and in Japanese, for a word that both versions document, shows results,
//   all of them pages of the same version, and the page loads the search
//   index of its own version only (/pagefind/ or /v2/pagefind/).
//
// The links of the v2 pages are checked by check-built-links.mjs, which
// reads dist/v2/ too (no broken link under /v2/).
//
//   node scripts/check-v2.mjs [--dist DIR] [--manifest FILE] [--repo DIR] [--no-browser]
//
// --manifest names the list of the v2 pages (default
// generated/pages-v2.json); --repo the git repository of the v3 pages,
// whose tags are read (default the parent of site/); --no-browser leaves out the search check.
//
// Exit status: 0 when every check passes, 1 otherwise (each problem is
// printed with its page), 2 on a usage error.
import fs from 'node:fs';
import path from 'node:path';
import { elements, hasClass, readHtml, textContent } from './lib/html.mjs';
import { newestFirst, repoTags } from './lib/release-notes.mjs';
import { latestReleaseTag, newestPrereleaseTag } from './lib/release-state.mjs';
import { distDir, fileOfRoute, finish, htmlFiles, repoDir, SITE_URL, V2_DIR, v2ManifestFile } from './lib/site.mjs';
import { serve } from './lib/serve.mjs';
import { PHONE } from './lib/patterns.mjs';

function usage(message) {
  console.error(`check-v2: ${message}`);
  console.error('usage: node scripts/check-v2.mjs [--dist DIR] [--manifest FILE] [--repo DIR] [--no-browser]');
  process.exit(2);
}
const opt = { dist: distDir, manifest: v2ManifestFile, repo: repoDir, browser: true };
const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i++) {
  if (argv[i] === '--no-browser') opt.browser = false;
  else if (['--dist', '--manifest', '--repo'].includes(argv[i]) && i + 1 < argv.length) opt[argv[i].slice(2)] = path.resolve(argv[++i]);
  else usage(`unknown argument ${argv[i]}`);
}
const v2 = path.join(opt.dist, V2_DIR);
if (!fs.existsSync(path.join(v2, 'index.html'))) usage(`${v2} has no index.html: run node scripts/build-v2.mjs --tree DIR first`);
if (!fs.existsSync(opt.manifest)) usage(`${opt.manifest} is missing: run node scripts/build-v2.mjs --tree DIR first`);
const { commit, pages } = JSON.parse(fs.readFileSync(opt.manifest, 'utf8'));

const problems = [];
const prefix = `${V2_DIR}/`;
const all = htmlFiles(opt.dist, { v2: true });
const files2 = all.filter((f) => f.startsWith(prefix));
const files3 = htmlFiles(opt.dist);
const urlPath = (file) => `/${file.replace(/index\.html$/, '')}`;

for (const page of pages) {
  const file = `${prefix}${fileOfRoute(page.route)}`;
  if (!files2.includes(file)) problems.push(`${page.source}: its page /${file.replace(/index\.html$/, '')} is not built`);
}

function langOf(tree) {
  const html = elements(tree).find((e) => e.tagName === 'html');
  return String(html?.properties?.lang ?? '');
}
function attr(e, name) {
  return e.properties?.[name] === undefined ? undefined : String(e.properties[name]);
}

// The release notes of the built site, by the group of the sidebar that
// lists them: the prefix of their URL ('/', '/ja/', '/v2/' or '/v2/ja/')
// gives the versions, from the newest.
const NOTE = /^(\/(?:v2\/)?(?:ja\/)?)releases\/(v\d+\.\d+\.\d+)\/$/;
const notes = new Map();
for (const file of all) {
  const m = NOTE.exec(urlPath(file));
  if (m) notes.set(m[1], [...(notes.get(m[1]) ?? []), m[2]].sort(newestFirst));
}
for (const start of ['/', '/ja/', '/v2/', '/v2/ja/']) if (!notes.has(start)) problems.push(`${start}releases/: the built site has no release notes there`);

// The sidebar and the previous and next links of a page. The home pages and
// the not-found page have no sidebar (no data-has-sidebar of <html>).
let sidebars = 0;
function checkReleaseOrder(all, where, ja) {
  if (attr(all.find((e) => e.tagName === 'html'), 'dataHasSidebar') === undefined) return;
  const pane = all.find((e) => hasClass(e, 'sidebar-content'));
  const links = elements(pane ?? {}).filter((e) => e.tagName === 'a').map((e) => attr(e, 'href'));
  const start = `${where.startsWith(`/${V2_DIR}/`) ? `/${V2_DIR}/` : '/'}${ja ? 'ja/' : ''}`;
  if (['security', 'contributing', 'concepts', 'releases'].some((slug) => where === `${start}${slug}/`)) {
    const list = elements(pane ?? {}).find((e) => hasClass(e, 'top-level'));
    const current = elements(list ?? {}).filter((e) => attr(e, 'ariaCurrent') === 'page');
    if (current.length !== 1 || attr(current[0], 'href') !== where) problems.push(`${where}: the sidebar must mark the group index as current`);
  }
  const group = links.filter((href) => href.startsWith(`${start}releases/`));
  const found = group.filter((href) => NOTE.test(href));
  const want = (notes.get(start) ?? []).map((v) => `${start}releases/${v}/`);
  if (JSON.stringify(found) !== JSON.stringify(want)) problems.push(`${where}: the sidebar lists the release notes as ${found.join(' ') || 'none'}, not from the newest: ${want.join(' ')}`);
  else if (JSON.stringify(group.slice(-found.length)) !== JSON.stringify(found)) problems.push(`${where}: the release notes are not the last links of their group of the sidebar: ${group.join(' ')}`);
  else sidebars++;
  if (!NOTE.test(where)) return;
  const at = links.indexOf(where);
  for (const [rel, neighbor] of [['prev', links[at - 1]], ['next', links[at + 1]]]) {
    const link = all.find((e) => e.tagName === 'a' && [].concat(e.properties?.rel ?? []).includes(rel) && e.properties?.href);
    if ((link && attr(link, 'href')) !== neighbor) problems.push(`${where}: its ${rel} link leads to ${link ? attr(link, 'href') : 'nothing'}, not to ${neighbor ?? 'nothing'}, its neighbor in the sidebar`);
  }
}

// The order of the guides in the sidebar: the order of the first links to
// them in the text of the documentation index (docs/README.md, /docs/ and
// /ja/docs/; /v2/ and /v2/ja/ in the v2 build), which presents them by
// reader task ("Site design acceptance" in site/DESIGN.md), with
// the guides that the index does not link after them. The English and the
// Japanese sidebar of a version list them in the same order, so that the
// previous and next links and the place after a language switch match.
const INDEX = { '/': '/docs/', '/ja/': '/ja/docs/', '/v2/': '/v2/', '/v2/ja/': '/v2/ja/' };
const indexOrder = new Map();
for (const [start, page] of Object.entries(INDEX)) {
  const file = path.join(opt.dist, fileOfRoute(page.slice(1, -1)));
  if (!fs.existsSync(file)) {
    problems.push(`${page}: the documentation index is not built`);
    continue;
  }
  const content = elements(readHtml(file)).find((e) => hasClass(e, 'site-markdown-content'));
  const hrefs = elements(content ?? {}).filter((e) => e.tagName === 'a').map((e) => String(attr(e, 'href') ?? '').replace(/#.*$/, ''));
  indexOrder.set(start, [...new Set(hrefs.filter((href) => href.startsWith(`${start}guides/`)))]);
}
const guideOrders = new Map();
function checkGuideOrder(all, where, ja) {
  if (attr(all.find((e) => e.tagName === 'html'), 'dataHasSidebar') === undefined) return;
  const start = `${where.startsWith(`/${V2_DIR}/`) ? `/${V2_DIR}/` : '/'}${ja ? 'ja/' : ''}`;
  if (guideOrders.has(start) || !indexOrder.has(start)) return;
  const pane = all.find((e) => hasClass(e, 'sidebar-content'));
  const top = elements(pane ?? {}).find((e) => e.tagName === 'ul' && hasClass(e, 'top-level'));
  const group = elements(top ?? {}).filter((e) => e.tagName === 'a').map((e) => attr(e, 'href')).filter((href) => href.startsWith(`${start}guides/`));
  guideOrders.set(start, group);
  const linked = indexOrder.get(start);
  const want = [...linked.filter((href) => group.includes(href)), ...group.filter((href) => !linked.includes(href))];
  if (JSON.stringify(group) !== JSON.stringify(want)) {
    const at = group.findIndex((href, i) => href !== want[i]);
    problems.push(`${where}: guide ${at + 1} of the sidebar is ${group[at]}, but the documentation index ${INDEX[start]} links ${want[at]} there; the sidebar lists the guides as ${group.join(' ')}, the index ${want.join(' ')} (fix the order of the guides in docs/README.md, or their places in SIDEBAR_ORDER of site/scripts/lib/site.mjs)`);
  }
}

// The banner of a release that is not out yet.
const tags = repoTags(opt.repo);
const stable = latestReleaseTag(opt.repo);
let unreleased = 0;
function checkUnreleased(all, where, ja) {
  const found = all.filter((e) => attr(e, 'dataBanner') === 'unreleased');
  const m = where.startsWith(`/${V2_DIR}/`) ? null : NOTE.exec(where);
  if (!m || tags.includes(m[2])) {
    if (found.length) problems.push(`${where}: ${found.length} banners of an unreleased version (data-banner="unreleased") on ${m ? `the page of ${m[2]}, which has its tag` : 'a page that is not a v3 page of release notes'}`);
    return;
  }
  if (found.length !== 1) {
    problems.push(`${where}: ${found.length} banners of an unreleased version (data-banner="unreleased"), not 1: the git tags have no ${m[2]}`);
    return;
  }
  const [banner] = found;
  const pre = newestPrereleaseTag(tags.filter((t) => t.startsWith(`${m[2]}-`)));
  const text = ja
    ? `${m[2]}は、まだリリースしていません。${pre ? `最新のプレリリースは${pre}、` : ''}最新の安定版は${stable}です。`
    : `${m[2]} is not released yet. The latest ${pre ? `pre-release is ${pre}, and the latest ` : ''}stable release is ${stable}.`;
  const got = textContent(banner).replace(/\s+/g, ' ').trim();
  if (got !== text) problems.push(`${where}: the banner of the unreleased version says "${got}", not "${text}"`);
  const links = elements(banner).filter((e) => e.tagName === 'a').map((e) => [textContent(e), attr(e, 'href')]);
  const want = [...(pre ? [pre] : []), stable].map((t) => [t, `https://github.com/matsumotory/ngx_mruby/releases/tag/${t}`]);
  if (JSON.stringify(links) !== JSON.stringify(want)) problems.push(`${where}: the links of the banner of the unreleased version are ${JSON.stringify(links)}, not ${JSON.stringify(want)}`);
  if (!hasClass(banner, 'site-banner')) problems.push(`${where}: the banner of the unreleased version has not the class site-banner`);
  if (banner.properties?.dataPagefindIgnore === undefined) problems.push(`${where}: the banner of the unreleased version has no data-pagefind-ignore, so the search index would hold it`);
  const lang = attr(banner, 'lang');
  if (ja ? lang !== 'ja' : lang !== undefined) problems.push(`${where}: the banner of the unreleased version has lang=${lang ?? '(none)'}`);
  unreleased++;
}

// The development status of the documentation line is distinct from the
// release status of the version described by a release-note page.
let developmentBanners = 0;
function checkDevelopment(all, where, ja) {
  const found = all.filter((e) => attr(e, 'dataBanner') === 'v3');
  // The band of versions of the home pages says it in their place
  // (check-home.mjs checks its versions and links).
  const home = where === '/' || where === '/ja/';
  const bands = all.filter((e) => attr(e, 'dataBanner') === 'versions');
  if (bands.length !== (home ? 1 : 0)) problems.push(`${where}: ${bands.length} bands of versions, expected ${home ? 1 : 0}`);
  const expected = !home && !where.startsWith(`/${V2_DIR}/`) && !tags.includes('v3.0.0');
  if (found.length !== (expected ? 1 : 0)) {
    problems.push(`${where}: ${found.length} v3 development banners, expected ${expected ? 1 : 0}`);
    return;
  }
  if (!expected) return;
  const [banner] = found;
  const text = ja
    ? 'v3系は開発中です。v2系の文書を見る（安定版）'
    : 'v3 is in development. Stable v2 documentation';
  const got = textContent(banner).replace(/\s+/g, ' ').trim();
  if (got !== text) problems.push(`${where}: development banner says "${got}", not "${text}"`);
  const links = elements(banner).filter((e) => e.tagName === 'a');
  const target = ja ? '/v2/ja/' : '/v2/';
  if (links.length !== 1 || attr(links[0], 'href') !== target) problems.push(`${where}: development banner must link once to ${target}`);
  if (!hasClass(banner, 'site-banner') || banner.properties?.dataPagefindIgnore === undefined) problems.push(`${where}: development banner must use site-banner and stay out of search`);
  if (attr(banner, 'lang') !== (ja ? 'ja' : 'en')) problems.push(`${where}: development banner has the wrong language`);
  const title = all.findIndex((e) => e.tagName === 'h1');
  const note = all.findIndex((e) => attr(e, 'dataBanner') === 'unreleased');
  const at = all.indexOf(banner);
  if (title < 0 || at >= title || (note >= 0 && at >= note)) problems.push(`${where}: development banner must precede the title and unreleased-note banner`);
  developmentBanners++;
}

let banners = 0;
for (const file of files2) {
  const tree = readHtml(path.join(opt.dist, file));
  const where = urlPath(file);
  const ja = langOf(tree) === 'ja';
  const all = elements(tree);
  const canonical = all.find((e) => e.tagName === 'link' && [].concat(e.properties?.rel ?? []).includes('canonical'));
  if (!canonical || !attr(canonical, 'href').startsWith(`${SITE_URL}/${prefix}`)) {
    problems.push(`${where}: its canonical URL ${canonical ? attr(canonical, 'href') : '(none)'} is not under ${SITE_URL}/${prefix}`);
  }
  checkDevelopment(all, where, ja);
  checkUnreleased(all, where, ja);
  checkReleaseOrder(all, where, ja);
  checkGuideOrder(all, where, ja);
  const found = all.filter((e) => attr(e, 'dataBanner') === 'v2');
  if (found.length !== 1) {
    problems.push(`${where}: ${found.length} v2 banners (data-banner="v2"), not 1`);
  } else {
    const banner = found[0];
    const link = elements(banner).find((e) => e.tagName === 'a');
    const want = ja ? '/ja/docs/' : '/docs/';
    if (!link || attr(link, 'href') !== want) problems.push(`${where}: the v2 banner has no link to ${want}`);
    const text = textContent(banner);
    if (!/v2(?![.\d])/.test(text) || !/v3(?![.\d])/.test(text)) problems.push(`${where}: the v2 banner does not name the v2 and v3 lines: "${text.trim()}"`);
    if (ja && !/[ぁ-んァ-ン]/.test(text)) problems.push(`${where}: the v2 banner of a Japanese page is not in Japanese`);
    if (!ja && /[ぁ-んァ-ン]/.test(text)) problems.push(`${where}: the v2 banner of an English page is not in English`);
    banners++;
  }
  const version = all.filter((e) => e.tagName === 'a' && hasClass(e, 'version-link'));
  const want = ja ? '/ja/docs/' : '/docs/';
  if (version.length === 0 || version.some((e) => attr(e, 'href') !== want)) {
    problems.push(`${where}: the version link of the footer does not lead to ${want} (${version.map((e) => attr(e, 'href')).join(', ') || 'none'})`);
  }
  const rest = where.slice(`/${V2_DIR}`.length);
  const other = `/${V2_DIR}${ja ? rest.replace(/^\/ja(\/|$)/, '/') : `/ja${rest}`}`;
  for (const e of all.filter((x) => x.tagName === 'a' && hasClass(x, 'language-link'))) {
    if (attr(e, 'href') !== other) problems.push(`${where}: a language link leads to ${attr(e, 'href')}, not ${other}`);
  }
}

for (const file of files3) {
  const tree = readHtml(path.join(opt.dist, file));
  const where = urlPath(file);
  const all = elements(tree);
  if (all.some((e) => attr(e, 'dataBanner') === 'v2')) problems.push(`${where}: a v3 page carries the v2 banner`);
  const ja = langOf(tree) === 'ja';
  checkDevelopment(all, where, ja);
  checkUnreleased(all, where, ja);
  checkReleaseOrder(all, where, ja);
  checkGuideOrder(all, where, ja);
  const want = ja ? '/v2/ja/' : '/v2/';
  // The plate at the foot of a home page says which documents it links, so its links have no classes.
  const plate = all.find((e) => hasClass(e, 'data-plate'));
  const version = plate ? elements(plate).filter((e) => attr(e, 'href')?.startsWith(`/${V2_DIR}/`)) : all.filter((e) => e.tagName === 'a' && hasClass(e, 'version-link'));
  if (version.length === 0 || version.some((e) => attr(e, 'href') !== want)) {
    problems.push(`${where}: the version link of the footer does not lead to ${want} (${version.map((e) => attr(e, 'href')).join(', ') || 'none'})`);
  }
}

for (const start of ['/', `/${V2_DIR}/`]) {
  const en = guideOrders.get(start);
  const jp = guideOrders.get(`${start}ja/`);
  if (!en || !jp) {
    problems.push(`${start} and ${start}ja/: no sidebar with guides to compare`);
    continue;
  }
  const strip = (hrefs, prefix) => hrefs.map((href) => href.slice(prefix.length));
  if (JSON.stringify(strip(en, start)) !== JSON.stringify(strip(jp, `${start}ja/`))) problems.push(`${start}ja/: the Japanese sidebar lists the guides as ${jp.join(' ')}, not in the order of the English one: ${en.join(' ')}`);
}

// The search check: a word of the directive reference of both versions.
const WORD = 'mruby_content_handler';
const SEARCHES = [
  { page: '/reference/directives/', version: 3 },
  { page: '/ja/reference/directives/', version: 3 },
  { page: '/v2/reference/directives/', version: 2 },
  { page: '/v2/ja/reference/directives/', version: 2 },
];
let searched = 0;
// The scroll of the sidebar: the release notes, whose rows are far down,
// and two pages near the top, which need no scroll.
const ROWS = ['/', '/ja/', '/v2/', '/v2/ja/'].flatMap((start) => {
  const versions = notes.get(start) ?? [];
  const near = [start.startsWith('/v2/') ? start : `${start}start/`, `${start}guides/install/`];
  return [...near, ...[versions[0], versions.at(-1)].filter(Boolean).map((v) => `${start}releases/${v}/`)];
});
let rows = 0;
let menuRows = 0;
if (opt.browser) {
  const { chromium, webkit } = await import('playwright');
  const server = await serve(opt.dist);
  const browser = await chromium.launch();
  try {
    for (const s of SEARCHES) {
      const tab = await browser.newPage({ viewport: { width: 1440, height: 900 } });
      const loaded = [];
      tab.on('request', (r) => {
        const p = new URL(r.url()).pathname;
        if (p.includes('/pagefind/')) loaded.push(p);
      });
      const where = `${s.page} (search for ${WORD})`;
      try {
        await tab.goto(`${server.url}${s.page}`, { waitUntil: 'load' });
        await tab.locator('button[data-open-modal]').click({ timeout: 5000 });
        await tab.locator('#site__search input').fill(WORD);
        await tab.waitForFunction(() => !document.querySelector('#site__search .pagefind-ui__loading') && document.querySelector('#site__search .pagefind-ui__result-link'), null, { timeout: 15000 });
        const hrefs = await tab.$$eval('#site__search .pagefind-ui__result-link', (links) => links.map((a) => new URL(a.href).pathname));
        const own = (p) => (s.version === 2 ? p.startsWith('/v2/') : !p.startsWith('/v2/'));
        const strays = hrefs.filter((p) => !own(p));
        if (strays.length) problems.push(`${where}: ${strays.length} of ${hrefs.length} results are pages of the other version: ${[...new Set(strays)].join(', ')}`);
        const index = s.version === 2 ? '/v2/pagefind/' : '/pagefind/';
        const other = loaded.filter((p) => !p.startsWith(index));
        if (!loaded.length) problems.push(`${where}: the page loaded no search index`);
        if (other.length) problems.push(`${where}: the page loaded files outside ${index}: ${[...new Set(other)].join(', ')}`);
        searched++;
      } catch (e) {
        problems.push(`${where}: no search result within 15 s (${e.message.split('\n')[0]})`);
      } finally {
        await tab.close();
      }
    }
    const tab = await browser.newPage({ viewport: { width: 1440, height: 900 } });
    for (const where of ROWS) {
      await tab.goto(`${server.url}${where}`, { waitUntil: 'load' });
      await tab.evaluate(() => document.fonts.ready);
      const r = await tab.evaluate(() => {
        const pane = document.querySelector('.sidebar-pane');
        const row = pane?.querySelector('.top-level [aria-current="page"]');
        if (!row) return null;
        const top = row.getBoundingClientRect().top - pane.getBoundingClientRect().top;
        return { top, bottom: top + row.offsetHeight, height: pane.clientHeight, scroll: pane.scrollTop };
      });
      if (!r) problems.push(`${where}: the sidebar marks no row as the current page`);
      else if (r.top < 0 || r.bottom > r.height) problems.push(`${where}: the row of the current page is at ${r.top} to ${r.bottom} px of the sidebar, outside its visible ${r.height} px (scrolled by ${r.scroll} px)`);
      else if (r.scroll > 0 && r.bottom + r.scroll <= r.height) problems.push(`${where}: the sidebar is scrolled by ${r.scroll} px, but the row of the current page is visible without it`);
      else rows++;
    }
    await tab.close();
    // The same pages on the phone pattern: the sidebar is a menu, closed
    // when the page opens; once the menu button opens it, the row of the
    // current page is inside the visible part of the menu and of the
    // screen.
    const phoneBrowser = await webkit.launch();
    try {
      const phone = await phoneBrowser.newPage({ viewport: { width: PHONE.width, height: PHONE.height } });
      for (const where of ROWS) {
        await phone.goto(`${server.url}${where}`, { waitUntil: 'load' });
        await phone.evaluate(() => document.fonts.ready);
        await phone.locator('button[popovertarget="site__sidebar"]').click();
        await phone.waitForFunction(() => document.querySelector('#site__sidebar')?.matches(':popover-open'));
        // The script of the sidebar scrolls the row after the toggle event:
        // wait until the row is in view, for at most 2 s, then measure
        await phone.waitForFunction(() => {
          const pane = document.querySelector('#site__sidebar');
          const row = pane?.querySelector('.top-level [aria-current="page"]');
          if (!row) return true;
          const box = row.getBoundingClientRect();
          const view = pane.getBoundingClientRect();
          return box.top >= Math.max(0, view.top) && box.bottom <= Math.min(innerHeight, view.bottom);
        }, null, { timeout: 2000 }).catch(() => {});
        const r = await phone.evaluate(() => {
          const pane = document.querySelector('#site__sidebar');
          const row = pane.querySelector('.top-level [aria-current="page"]');
          if (!row) return null;
          const box = row.getBoundingClientRect();
          const view = pane.getBoundingClientRect();
          return { top: Math.round(box.top), bottom: Math.round(box.bottom), paneTop: Math.round(view.top), paneBottom: Math.round(view.bottom), height: innerHeight, scroll: pane.scrollTop };
        });
        if (!r) problems.push(`${where} at ${PHONE.width} px: the open menu marks no row as the current page`);
        else if (r.top < Math.max(0, r.paneTop) || r.bottom > Math.min(r.height, r.paneBottom)) problems.push(`${where} at ${PHONE.width} by ${PHONE.height} px in WebKit: with the menu open, the row of the current page is at ${r.top} to ${r.bottom} px, outside the visible menu (${r.paneTop} to ${Math.min(r.height, r.paneBottom)} px, scrolled by ${r.scroll} px)`);
        else menuRows++;
      }
      await phone.close();
    } finally {
      await phoneBrowser.close();
    }
  } finally {
    await browser.close();
    await server.close();
  }
}

finish(
  'check-v2',
  problems,
  `${pages.length} v2 pages of ${String(commit).slice(0, 12)}, ${files2.length} HTML files under /v2/ with ${banners} banners and version links to /docs/, ${files3.length} v3 pages without it and with version links to /v2/, ${developmentBanners} development banners; ${unreleased} v3 pages of release notes without a tag carry the banner of an unreleased version (newest stable tag ${stable}); ${sidebars} sidebars list the release notes from the newest; the guides of ${guideOrders.size} sidebars follow their documentation index (${[...guideOrders.values()].map((g) => g.length).join(', ')} guides); ${opt.browser ? `${searched} of ${SEARCHES.length} searches in Chromium showed results, ${rows} of ${ROWS.length} pages open with their row of the sidebar in view, and ${menuRows} of ${ROWS.length} show it in view when the menu opens at ${PHONE.width} px` : 'search and the scroll of the sidebar not checked (--no-browser)'}`,
);

// Project information on the built site (site/DESIGN.md, "Components and interactions").
// The two v2 entry pages have the strip of development-practice badges, and
// no other page shows a badge. Every page has the shared header, menu and
// footer, and the home pages have a header and a footer of their own and no
// menu (site/DESIGN.md, "The home page").
//
//   node scripts/check-project-badges.mjs [--dist DIR] [--out DIR] [--browser]
//
// --browser checks image sizing and fallback, keyboard order and geometry
// in Chromium and WebKit, with local stand-ins for all external images.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { elements, hasClass, readHtml, textContent } from './lib/html.mjs';
import { patternsFor } from './lib/patterns.mjs';
import { htmlFiles } from './lib/site.mjs';
import { BADGE_FIXTURES, LICENSE_BADGE_SRC, projectBadges } from './lib/project-badges.mjs';
const args = process.argv.slice(2);
let browserCheck = false, dist = path.resolve('dist'), out = path.resolve('build-screenshots/badges');
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--browser') browserCheck = true;
  else if (args[i] === '--dist' && args[i + 1]) dist = path.resolve(args[++i]);
  else if (args[i] === '--out' && args[i + 1]) out = path.resolve(args[++i]);
  else throw new Error(`unknown argument ${args[i]}`);
}
const INDEX_PAGES = ['v2/index.html', 'v2/ja/index.html'];
const HOME_PAGES = ['index.html', 'ja/index.html'];
const pages = htmlFiles(dist, { v2: true });
assert.ok(pages.length, 'built HTML is required');
for (const file of [...INDEX_PAGES, ...HOME_PAGES]) assert.ok(pages.includes(file), `${file}: index page missing (run build-v2.mjs after npm run build)`);
const license = fs.readFileSync(path.join(dist, LICENSE_BADGE_SRC), 'utf8');
assert.match(license, /^<svg [^>]*width="78" height="20"/, `${LICENSE_BADGE_SRC}: a 78 by 20 SVG`);
// The site's own badges draw white text on their fills: at least 4.5:1
// (WCAG 1.4.3, 4.6).
const luminance = hex => { const h = hex.length === 4 ? '#' + [...hex.slice(1)].map(x => x + x).join('') : hex; const c = [1, 3, 5].map(i => parseInt(h.slice(i, i + 2), 16) / 255).map(x => x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4); return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]; };
for (const [name, svg] of [[LICENSE_BADGE_SRC, license]]) {
  // The filled parts are the rects of the clipped group, not the clip path.
  const group = svg.match(/<g clip-path="[^"]*">(.*?)<\/g>/)?.[1] ?? '';
  const fills = [...group.matchAll(/<rect [^>]*fill="(#[0-9a-fA-F]{3}|#[0-9a-fA-F]{6})"/g)].map(m => m[1]);
  assert.ok(fills.length >= 2, `${name}: two filled parts`);
  for (const fill of fills) assert.ok(1.05 / (luminance(fill) + 0.05) >= 4.5, `${name}: white on ${fill} is ${(1.05 / (luminance(fill) + 0.05)).toFixed(2)}:1, under 4.5:1`);
}
for (const file of pages) {
  const all = elements(readHtml(path.join(dist, file))), isHome = HOME_PAGES.includes(file);
  const footer = all.find(el => hasClass(el, isHome ? 'home-footer' : 'site-footer'));
  assert.ok(footer, `${file}: the footer is missing`);
  const main = all.find(el => el.tagName === 'main');
  assert.ok(main && !elements(main).includes(footer), `${file}: the footer is outside main`);
  if (!isHome) assert.ok(footer.children.some(el => hasClass(el, 'footer-inner')), `${file}: the footer has its inner container`);
  const footerLinks = elements(footer).filter(el => el.tagName === 'a');
  assert.equal(elements(footer).filter(el => el.tagName === 'img' || /^h[1-6]$/.test(el.tagName) || hasClass(el, 'project-badge')).length, 0, `${file}: the footer holds text links only, without headings`);
  const ref = file.startsWith('v2/') ? 'master' : 'next';
  const lang = file.startsWith('ja/') || file.startsWith('v2/ja/') ? 'ja' : 'en';
  const base = ref === 'master' ? '/v2' : '';
  const prefix = lang === 'ja' ? '/ja' : '';
  const github = 'https://github.com/matsumotory/ngx_mruby';
  // The links of the footer, in their order: the same on every page of a
  // version and language, and on a page made from a Markdown source the
  // link to it and the date of the source.
  const sourcePage = path.basename(file) !== '404.html' && !isHome;
  const markdown = footerLinks.find(el => hasClass(el, 'doc-markdown'));
  assert.equal(Boolean(markdown), sourcePage, `${file}: a link to the Markdown on the pages made from one, and on no other`);
  if (markdown) assert.ok(markdown.properties.href.startsWith(`${base}/markdown/`) && markdown.properties.href.endsWith('.md'), `${file}: the footer links the document's Markdown`);
  assert.equal(elements(footer).filter(el => el.tagName === 'time' && el.properties.dateTime).length, sourcePage ? 1 : 0, `${file}: the last-updated date of the pages made from a source`);
  const docs = ref === 'next' ? `${prefix}/docs/` : `/v2${prefix}/`, otherVersion = ref === 'next' ? `/v2${prefix}/` : `${prefix}/docs/`;
  const [releases, security, contributing] = ['releases', 'security', 'contributing'].map(name => `${base}${prefix}/${name}/`), llms = `${base}${prefix}/llms.txt`;
  // On a home page, the versions come from the git tags (check-home.mjs).
  const versions = new Set(elements(footer).filter(el => el.properties?.dataBanner === 'versions').flatMap(elements));
  assert.deepEqual(footerLinks.filter(el => el !== markdown && !versions.has(el)).map(el => el.properties.href), [
    ...(isHome ? [docs, otherVersion, releases, security, contributing, github, llms] : [releases, otherVersion, security, contributing, llms]),
    'https://github.com/matsumotory', `${github}/blob/${ref}/LICENSE`,
  ], `${file}: the links of the footer`);
  if (!isHome) assert.ok(footerLinks.some(el => hasClass(el, 'version-link') && el.properties.href === otherVersion), `${file}: the footer links the other version in the current language`);
  assert.equal(textContent(footerLinks.at(-1)), 'MIT', `${file}: real MIT license link`);
  // The LICENSE file has the copyright and its years.
  assert.ok(!/©|developers/.test(textContent(footer)), `${file}: a copyright beside the link to the license`);
  // The header holds five things, and the menu what a phone's header leaves out,
  // with the section links where no sidebar has them as its groups. The version link stands in the footer only
  // (check-v2.mjs checks its target). The header of a home page has the button
  // that hands over an ask in place of the search and the theme, and what it
  // leaves out is in the footer, so there is no menu.
  const header = all.find(el => hasClass(el, isHome ? 'home-header' : 'site-header'));
  const menu = all.find(el => hasClass(el, 'site-menu'));
  assert.ok(header && Boolean(menu) !== isHome, `${file}: the header, and the menu on the pages of the documentation only`);
  const linksOf = part => elements(part).filter(el => el.tagName === 'a' && el.properties.href).map(el => hasClass(el, 'language-link') ? 'language' : el.properties.href);
  const root = lang === 'ja' ? '/ja/' : '/';
  assert.deepEqual(linksOf(header), [root, docs, 'language', isHome ? '#agent' : github], `${file}: the links of the header`);
  const sections = [docs, releases, security, contributing], sidebar = all.find(el => hasClass(el, 'top-level'));
  if (menu) assert.deepEqual(linksOf(menu).filter(Boolean), ['language', github, ...(sidebar ? [] : sections)], `${file}: the links of the menu`);
  if (sidebar) assert.deepEqual(sections.filter(href => !linksOf(sidebar).includes(href)), [], `${file}: the sidebar has the sections that the menu leaves out`);
  assert.equal(elements(header).filter(el => el.properties.dataOpenModal !== undefined).length, isHome ? 0 : 1, `${file}: search in the header`);
  // The home pages have one palette, so there is no theme to choose.
  const themes = isHome ? 0 : 1;
  for (const [name, part] of [['header', header], ...(menu ? [['menu', menu]] : [])]) assert.equal(elements(part).filter(el => el.tagName === 'ngx-theme-toggle').length, themes, `${file}: the theme button in the ${name}`);
  const rows = all.filter(el => hasClass(el, 'project-badges'));
  if (!INDEX_PAGES.includes(file)) {
    assert.equal(rows.length, 0, `${file}: the strip belongs to the v2 index pages only`);
    continue;
  }
  assert.equal(rows.length, 1, `${file}: exactly one strip of development practices`);
  const h1 = all.find(el => el.tagName === 'h1' && el.properties.id === '_top');
  assert.ok(h1, `${file}: h1#_top`);
  assert.ok(all.indexOf(h1) < all.indexOf(rows[0]), `${file}: the strip comes after the heading`);
  assert.equal(rows[0].tagName, 'ul', file);
  assert.ok(rows[0].properties.ariaLabel, `${file}: the strip has a name`);
  const links = elements(rows[0]).filter(el => el.tagName === 'a');
  const want = projectBadges(ref, lang);
  assert.deepEqual(links.map(el => el.properties.dataBadge), want.map(b => b.id), `${file}: order of the badges`);
  want.forEach((badge, i) => {
    assert.equal(links[i].properties.href, badge.href, `${file}: ${badge.id} href`);
    const images = elements(links[i]).filter(el => el.tagName === 'img');
    assert.equal(images.length, 1, `${file}: ${badge.id} image`);
    for (const key of ['src', 'alt', 'width', 'height']) assert.equal(String(images[0].properties[key]), String(badge[key]), `${file}: ${badge.id} ${key}`);
    assert.equal(images[0].properties.referrerPolicy, 'no-referrer', `${file}: ${badge.id} referrer policy`);
    assert.equal(images[0].properties.loading, undefined, `${file}: ${badge.id} is in the first view: no lazy loading`);
  });
}
console.log(`check-project-badges: /v2/ and /v2/ja/ have one strip of the exact workflow, OpenSSF and license badges for master after the h1, and ${pages.length - INDEX_PAGES.length} other pages have none; ${pages.length} pages have the header, the menu and the footer of their version and language; no external fetch in this static check`);

if (browserCheck) {
  const { chromium, webkit } = await import('playwright');
  const { serve } = await import('./lib/serve.mjs');
  const { readOnlyContext } = await import('./lib/read-only-browser.mjs');
  const server = await serve(dist);
  fs.mkdirSync(out, { recursive: true });
  const routes = { '/v2/': 'master', '/v2/ja/': 'master' };
  const records = [];
  const total = Object.keys(routes).length * 2 * 3;
  let complete = false;
  // Geometry of the strip, the heading and the line above the strip, in CSS px.
  const measure = (page, rowSelector) => page.evaluate((rowSelector) => {
    const box = el => { const r = el.getBoundingClientRect(); return { left: r.left, right: r.right, top: r.top, bottom: r.bottom, width: r.width, height: r.height }; };
    const row = document.querySelector(rowSelector);
    // The row that hands the page to an agent stands above the strip.
    const above = document.querySelector('page-actions');
    return {
      row: box(row),
      above: box(above),
      h1: box(document.querySelector('h1#_top')),
      links: [...row.querySelectorAll('a')].map(box),
      images: [...row.querySelectorAll('img')].map(el => ({ ...box(el), attrWidth: Number(el.getAttribute('width')), attrHeight: Number(el.getAttribute('height')), complete: el.complete, naturalWidth: el.naturalWidth, external: /^https:/.test(el.getAttribute('src')) })),
      // Lines of the heading: the distinct tops of its text's line boxes.
      h1Lines: (() => {
        const tops = [];
        const walker = document.createTreeWalker(document.querySelector('h1#_top'), NodeFilter.SHOW_TEXT);
        for (let n = walker.nextNode(); n; n = walker.nextNode()) {
          if (!n.data.trim()) continue;
          const range = document.createRange();
          range.selectNodeContents(n);
          for (const r of range.getClientRects()) if (r.width > 0 && !tops.some(t => Math.abs(t - r.top) < r.height / 2)) tops.push(r.top);
        }
        return tops.length;
      })(),
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth,
    };
  }, rowSelector);
  try {
    for (const engineName of ['chromium', 'webkit']) {
      const { width, height } = patternsFor(engineName)[0];
      const phone = engineName === 'webkit';
      const browser = await { chromium, webkit }[engineName].launch();
      try {
        for (const [route, ref] of Object.entries(routes)) {
          const loaded = {};
          const rowSelector = '.project-badges';
          const want = projectBadges(ref, 'en');
          // Light and dark with the stand-ins, then light with every external
          // image failing (no stand-in: the read-only context blocks them).
          for (const [colorScheme, failing] of [['light', false], ['dark', false], ['light', true]]) {
            const label = `${engineName} ${route} ${colorScheme}${failing ? ' failing images' : ''}`;
            const { context, blocked, close } = await readOnlyContext(browser, server.url, { viewport: { width, height }, colorScheme, reducedMotion: 'reduce' }, failing ? {} : BADGE_FIXTURES);
            try {
              const page = await context.newPage();
              const errors = [];
              page.on('pageerror', error => errors.push(error.message));
              await page.goto(server.url + route, { waitUntil: 'load' });
              await page.evaluate(() => document.fonts.ready);
              if (!failing) {
                await page.waitForFunction((sel) => [...document.querySelectorAll(`${sel} img`)].every(image => image.complete && image.naturalWidth > 0), rowSelector);
                await page.locator(`${rowSelector} img`).evaluateAll(images => Promise.all(images.map(image => image.decode())));
              } else {
                await page.waitForFunction((sel) => [...document.querySelectorAll(`${sel} img`)].every(image => image.complete), rowSelector);
              }
              const m = await measure(page, rowSelector);
              assert.equal(m.images.length, want.length, `${label}: ${want.length} badges`);
              m.images.forEach((image, i) => {
                assert.ok(Math.abs(image.width - image.attrWidth) < 0.5 && Math.abs(image.height - image.attrHeight) < 0.5, `${label}: badge ${i} is ${image.width} by ${image.height}, not ${image.attrWidth} by ${image.attrHeight}`);
                assert.ok(image.left >= 0 && image.right <= width, `${label}: badge ${i} clips at ${width}`);
              });
              const external = m.images.filter(image => image.external);
              if (!failing) assert.ok(m.images.every(image => image.complete && image.naturalWidth > 0), `${label}: every badge decodes`);
              else assert.ok(external.every(image => image.naturalWidth === 0), `${label}: the external badges failed`);
              assert.ok(Math.abs(m.row.left - m.above.left) < 1 && Math.abs(m.links[0].left - m.above.left) < 1, `${label}: the strip starts at ${m.row.left} and its first badge at ${m.links[0].left}, the row above at ${m.above.left}`);
              const gap = m.row.top - m.above.bottom;
              // The strip takes space-4 (16px) after the row.
              assert.ok(Math.abs(gap - 16) < 1, `${label}: ${gap} px above the strip, expected 16`);
              const tops = [...new Set(m.links.map(link => Math.round(link.top)))];
              // The documentation column can wrap the strip onto two lines.
              assert.ok(tops.length <= (phone ? 4 : 2), `${label}: the strip takes ${tops.length} lines at ${width} px`);
              m.links.forEach((link, i) => {
                assert.ok(link.height >= 24, `${label}: badge link ${i} is ${link.height} px high, under 24 (site/DESIGN.md, "Components and interactions")`);
                const next = m.links[i + 1];
                if (next && Math.round(next.top) === Math.round(link.top)) assert.ok(Math.abs(next.left - link.right - 8) < 1, `${label}: ${next.left - link.right} px between badges ${i} and ${i + 1}, not 8`);
              });
              assert.ok(m.scrollWidth <= m.innerWidth + 1, `${label}: no horizontal page scroll`);
              // The heading of an index page takes one line at 1440 px and
              // at most two at 402 px: this check's own limits.
              assert.ok(m.h1Lines >= 1 && m.h1Lines <= (phone ? 2 : 1), `${label}: the heading takes ${m.h1Lines} lines at ${width} px`);
              if (failing) {
                const base = loaded.light;
                for (const key of ['top', 'left', 'width', 'height']) assert.ok(Math.abs(m.row[key] - base.row[key]) < 0.5, `${label}: the strip's ${key} changed from ${base.row[key]} to ${m.row[key]} when the images failed`);
                assert.deepEqual(blocked.length, external.length, `${label}: the ${external.length} external images were refused`);
              } else {
                loaded[colorScheme] = m;
                // Keyboard order through the strip. WebKit's native link
                // navigation uses Option-Tab, as in check-focus.mjs.
                await page.locator(`${rowSelector} a`).first().focus();
                for (let i = 1; i < m.links.length; i++) {
                  await page.keyboard.press(phone ? 'Alt+Tab' : 'Tab', { delay: 60 });
                  assert.equal(await page.evaluate(([sel, i]) => document.activeElement === document.querySelectorAll(`${sel} a`)[i], [rowSelector, i]), true, `${label}: Tab reaches badge ${i}`);
                }
                await page.evaluate(() => document.activeElement.blur());
                assert.deepEqual(blocked, [], `${label}: only same-origin GET and the badge stand-ins are allowed`);
              }
              const name = `${engineName}-${width}-${route.replaceAll('/', '-').replace(/^-|-$/g, '')}-${colorScheme}${failing ? '-failing' : ''}.png`;
              const scrollY = await page.evaluate(() => scrollY);
              await page.screenshot({ path: path.join(out, name), fullPage: true, clip: { x: 0, y: 0, width, height: Math.ceil(scrollY + m.row.bottom + 32) } });
              assert.deepEqual(errors, [], `${label}: no page exception`);
              records.push({ route, engine: engineName, width, colorScheme, failing, rowLines: tops.length, headingLines: m.h1Lines, spaceAboveStrip: m.row.top - m.above.bottom, stripTop: m.row.top, file: name });
            } catch (error) {
              console.error(`check-project-badges state: ${label}; ${records.length}/${total} complete`);
              throw error;
            } finally { await close(); }
          }
        }
      } finally { await browser.close(); }
    }
    complete = true;
  } finally {
    try { await server.close(); } catch (error) { complete = false; throw error; }
    finally {
      const manifest = JSON.parse(fs.readFileSync(path.join(dist, 'docs-index.json'), 'utf8'));
      const v2 = JSON.parse(fs.readFileSync(path.join(dist, 'v2/docs-index.json'), 'utf8'));
      fs.writeFileSync(path.join(out, 'evidence.json'), JSON.stringify({ source_revision: manifest.source_revision, v2_source_revision: v2.source_revision, working_tree_clean: manifest.working_tree_clean, complete: complete && records.length === total, pages: records }, null, 2) + '\n');
    }
  }
  console.log(`check-project-badges: ${records.length} states of the strip at Chromium ${patternsFor('chromium')[0].width} px and WebKit ${patternsFor('webkit')[0].width} px with the local stand-ins (/v2/, /v2/ja/; light, dark, and light with the external images failing): sizes, left edge, the space above the strip, line counts of the strip and the heading, keyboard order, and the strip's box kept when the images fail`);
}

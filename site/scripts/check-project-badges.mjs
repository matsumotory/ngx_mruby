// Project information on the built site (site/DESIGN.md, "Components and interactions").
// The home pages keep a compact test-workflow badge and a text link to the
// newest stable release. The two v2 entry pages keep the full badge strip.
// Every page has the shared footer and the consistent GitHub star count.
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
import { htmlFiles, repoDir } from './lib/site.mjs';
import { latestReleaseTag } from './lib/release-state.mjs';
import { BADGE_FIXTURES, LICENSE_BADGE_SRC, githubStars, projectBadges } from './lib/project-badges.mjs';
const args = process.argv.slice(2);
let browserCheck = false, dist = path.resolve('dist'), out = path.resolve('build-screenshots/badges');
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--browser') browserCheck = true;
  else if (args[i] === '--dist' && args[i + 1]) dist = path.resolve(args[++i]);
  else if (args[i] === '--out' && args[i + 1]) out = path.resolve(args[++i]);
  else throw new Error(`unknown argument ${args[i]}`);
}
const INDEX_PAGES = { 'index.html': ['next', 'en'], 'ja/index.html': ['next', 'ja'], 'v2/index.html': ['master', 'en'], 'v2/ja/index.html': ['master', 'ja'] };
const HOME_PAGES = ['index.html', 'ja/index.html'];
const pages = htmlFiles(dist, { v2: true });
assert.ok(pages.length, 'built HTML is required');
for (const file of Object.keys(INDEX_PAGES)) assert.ok(pages.includes(file), `${file}: index page missing (run build-v2.mjs after npm run build)`);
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
// The release that the home pages must name: the newest stable tag, when
// this checkout has the tags (the build job of site.yml has the whole
// history; a local clone may have none).
let releaseTag = null;
try { releaseTag = latestReleaseTag(repoDir); } catch { releaseTag = null; }
// The star count that the build was given, when this process has it.
const givenStars = githubStars('en');
const starCounts = new Set();
for (const file of pages) {
  const all = elements(readHtml(path.join(dist, file)));
  const footer = all.find(el => hasClass(el, 'site-footer'));
  assert.ok(footer, `${file}: shared footer missing`);
  const main = all.find(el => el.tagName === 'main');
  assert.ok(main && !elements(main).includes(footer), `${file}: the footer is outside main`);
  assert.ok(footer.children.some(el => hasClass(el, 'footer-inner')), `${file}: the shared footer has an inner container`);
  const footerLinks = elements(footer).filter(el => el.tagName === 'a');
  assert.equal(elements(footer).filter(el => el.tagName === 'img' || hasClass(el, 'project-badge')).length, 0, `${file}: the footer holds text links only`);
  const ref = file.startsWith('v2/') ? 'master' : 'next';
  const lang = file.startsWith('ja/') || file.startsWith('v2/ja/') ? 'ja' : 'en';
  const base = ref === 'master' ? '/v2' : '';
  const prefix = lang === 'ja' ? '/ja' : '';
  assert.ok(footerLinks.some(el => el.properties.href === `https://github.com/matsumotory/ngx_mruby/blob/${ref}/LICENSE` && textContent(el) === 'MIT'), `${file}: real MIT license link`);
  assert.ok(footerLinks.some(el => hasClass(el, 'doc-index') && el.properties.href === `${base}/docs-index.json`), `${file}: document index for the current version`);
  const pageMissing = path.basename(file) === '404.html';
  if (!pageMissing && !HOME_PAGES.includes(file)) {
    const markdown = footerLinks.find(el => hasClass(el, 'doc-markdown'));
    assert.ok(markdown?.properties.href.startsWith(`${base}/markdown/`) && markdown.properties.href.endsWith('.md'), `${file}: the footer links the document's Markdown`);
  }
  if (!pageMissing) assert.ok(elements(footer).some(el => el.tagName === 'time' && el.properties.dateTime), `${file}: last-updated date`);
  // The version link stands in the footer, and
  // not in the header or the menu (site/DESIGN.md, "Components and interactions"; check-v2.mjs checks its target).
  const header = all.find(el => hasClass(el, 'site-header'));
  const menu = all.find(el => hasClass(el, 'site-menu'));
  assert.ok(header && menu, `${file}: header and menu`);
  for (const [name, part] of [['header', header], ['menu', menu]]) assert.equal(elements(part).filter(el => el.tagName === 'a' && (hasClass(el, 'version-link') || /\/v2\/(ja\/)?$|^\/(ja\/)?docs\/$/.test(String(el.properties.href)) && /(x|v[23]) docs|(x|v[23]系)のドキュメント/.test(textContent(el)))).length, 0, `${file}: no version link in the ${name}`);
  // The footer's groups, as this check requires them: documentation starts with its own 3.x
  // index on 3.x pages, then the other version; project; language.
  const groups = elements(footer).filter(el => el.tagName === 'nav' && hasClass(el, 'footer-group'));
  assert.equal(groups.length, 3, `${file}: three groups of links in the footer`);
  const firstLinks = groups.map(group => elements(group).find(el => el.tagName === 'a'));
  const docsLinks = elements(groups[0]).filter(el => el.tagName === 'a');
  const versionIndex = ref === 'next' ? 1 : 0;
  if (ref === 'next') {
    assert.equal(docsLinks[0]?.properties.href, lang === 'ja' ? '/ja/docs/' : '/docs/', `${file}: the current documentation opens the footer group`);
    assert.equal(textContent(docsLinks[0]), lang === 'ja' ? 'v3系のドキュメント' : 'v3 docs', `${file}: the current documentation is labeled by version and language`);
  }
  assert.ok(docsLinks[versionIndex] && hasClass(docsLinks[versionIndex], 'version-link'), `${file}: the other version follows the current documentation where present`);
  assert.equal(docsLinks[versionIndex].properties.href, ref === 'next' ? `/v2${prefix}/` : `${prefix}/docs/`, `${file}: link to the other version in the current language`);
  assert.ok(docsLinks.some(el => el.properties.href === `${base}${prefix}/releases/`), `${file}: versioned releases link`);
  for (const href of ['https://github.com/matsumotory/ngx_mruby', `${base}${prefix}/security/`, `${base}${prefix}/contributing/`]) {
    assert.ok(footerLinks.some(el => el.properties.href === href), `${file}: the footer links to ${href}`);
  }
  assert.ok(firstLinks[2] && hasClass(firstLinks[2], 'language-link'), `${file}: the language group of the footer holds the language link`);
  assert.ok(footerLinks.some(el => el.properties.href === 'https://github.com/matsumotory'), `${file}: the footer names who leads the project, with a link`);
  // The GitHub links of the header and the menu: the same count or none.
  const githubLinks = all.filter(el => el.tagName === 'a' && hasClass(el, 'github-link'));
  assert.ok(githubLinks.length >= 1, `${file}: GitHub link missing`);
  for (const link of githubLinks) {
    const stars = elements(link).filter(el => hasClass(el, 'github-stars'));
    assert.ok(stars.length <= 1, `${file}: one star count per GitHub link`);
    if (!stars.length) { starCounts.add('none'); continue; }
    const { dataStars, dataStarsDate } = stars[0].properties;
    const want = githubStars(lang, { NGX_MRUBY_SITE_STARS: String(dataStars), NGX_MRUBY_SITE_STARS_DATE: String(dataStarsDate) });
    const spans = elements(stars[0]).filter(el => el.tagName === 'span');
    assert.equal(textContent(spans.find(el => el.properties.ariaHidden === 'true') ?? { children: [] }), want.short, `${file}: the short star count`);
    assert.equal(textContent(spans.find(el => hasClass(el, 'sr-only')) ?? { children: [] }), want.label, `${file}: the star count read by assistive technology`);
    assert.equal(stars[0].properties.title, want.title, `${file}: the title of the star count`);
    starCounts.add(`${dataStars} ${dataStarsDate}`);
  }
  const releases = all.filter(el => el.tagName === 'a' && hasClass(el, 'stable-release-link'));
  if (HOME_PAGES.includes(file)) {
    assert.equal(releases.length, 1, `${file}: one stable-release text link`);
    const status = all.find(el => hasClass(el, 'v3-status') && elements(el).includes(releases[0]));
    assert.ok(status, `${file}: the stable-release link belongs to the hero status`);
    const tag = releases[0].properties.dataRelease;
    if (releaseTag) assert.equal(tag, releaseTag, `${file}: the stable-release link names the newest tagged stable release`);
    assert.equal(releases[0].properties.href, `https://github.com/matsumotory/ngx_mruby/releases/tag/${tag}`, `${file}: stable release href`);
    assert.match(textContent(releases[0]), /v?\d+\.\d+\.\d+/, `${file}: readable stable release name`);
  } else {
    assert.equal(releases.length, 0, `${file}: the stable-release hero link belongs to the home pages only`);
  }
  const rows = all.filter(el => hasClass(el, 'project-badges'));
  const quality = all.filter(el => hasClass(el, 'project-quality'));
  // The home pages: no strip, but one quiet line at the end of the hero,
  // after the status line: a text link to the test workflow and its badge
  // (site/DESIGN.md, "Reading order").
  if (HOME_PAGES.includes(file)) {
    assert.equal(rows.length, 0, `${file}: the home page has no strip of badges`);
    assert.equal(quality.length, 1, `${file}: one line of the CI state`);
    const meta = all.find(el => hasClass(el, 'v3-meta'));
    assert.ok(meta && elements(meta).includes(quality[0]), `${file}: the line of the CI state is in the hero's .v3-meta`);
    const status = elements(meta).find(el => hasClass(el, 'v3-status'));
    assert.ok(status && elements(meta).indexOf(status) < elements(meta).indexOf(quality[0]), `${file}: the line of the CI state follows the status line`);
    const [badge] = projectBadges(ref, lang);
    const qLinks = elements(quality[0]).filter(el => el.tagName === 'a');
    assert.equal(qLinks.length, 1, `${file}: one link in the line of the CI state`);
    assert.equal(qLinks[0].properties.href, badge.href, `${file}: the line links ${badge.href}`);
    assert.ok(textContent(qLinks[0]).trim(), `${file}: the link of the CI state has text`);
    const qImages = elements(quality[0]).filter(el => el.tagName === 'img');
    assert.equal(qImages.length, 1, `${file}: one badge in the line of the CI state`);
    for (const key of ['src', 'alt', 'width', 'height']) assert.equal(String(qImages[0].properties[key]), String(badge[key]), `${file}: ${badge.id} ${key}`);
    assert.equal(qImages[0].properties.referrerPolicy, 'no-referrer', `${file}: ${badge.id} referrer policy`);
    assert.equal(qImages[0].properties.loading, undefined, `${file}: ${badge.id} is in the first view: no lazy loading`);
    continue;
  }
  assert.equal(quality.length, 0, `${file}: the line of the CI state belongs to the home pages only`);
  if (!INDEX_PAGES[file]) {
    assert.equal(rows.length, 0, `${file}: the strip belongs to the index pages only`);
    continue;
  }
  const [pageRef] = INDEX_PAGES[file];
  assert.equal(pageRef, ref, file);
  assert.equal(rows.length, 1, `${file}: exactly one strip of development practices`);
  const h1 = all.find(el => el.tagName === 'h1' && el.properties.id === '_top');
  assert.ok(h1, `${file}: h1#_top`);
  assert.ok(all.indexOf(h1) < all.indexOf(rows[0]), `${file}: the strip comes after the heading`);
  assert.ok(!all.some(el => hasClass(el, 'hero-heading') && elements(el).includes(rows[0])), `${file}: the strip is outside the heading's block`);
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
assert.equal(starCounts.size, 1, `the GitHub links of the pages carry different star counts: ${[...starCounts].join(', ')}`);
const [starCount] = starCounts;
if (givenStars) assert.equal(starCount, `${givenStars.count} ${givenStars.date}`, `the pages carry the star count ${starCount}, not the given ${givenStars.count} of ${givenStars.date}`);
console.log(`check-project-badges: /v2/ and /v2/ja/ have one strip of the exact workflow, OpenSSF and license badges for master after the h1; / and /ja/ have one line of the CI state with the test badge of next after the status line of the hero; ${pages.length - 4} other pages have neither; the home pages name the release ${releaseTag ? `${releaseTag}, the newest stable tag` : 'a stable tag (no tags in this checkout to compare)'}; ${pages.length} pages carry the star count ${starCount === 'none' ? 'none' : starCount}${givenStars ? ', as given' : ''}; ${pages.length} footers hold text links only with the version's LICENSE link; no external fetch in this static check`);

if (browserCheck) {
  const { chromium, webkit } = await import('playwright');
  const { serve } = await import('./lib/serve.mjs');
  const { readOnlyContext } = await import('./lib/read-only-browser.mjs');
  const server = await serve(dist);
  fs.mkdirSync(out, { recursive: true });
  const routes = { '/': 'next', '/ja/': 'next', '/v2/': 'master', '/v2/ja/': 'master' };
  const records = [];
  const total = Object.keys(routes).length * 2 * 3;
  let complete = false;
  // Geometry of the strip, the heading and the line above the strip, in CSS px.
  const measure = (page, rowSelector) => page.evaluate((rowSelector) => {
    const box = el => { const r = el.getBoundingClientRect(); return { left: r.left, right: r.right, top: r.top, bottom: r.bottom, width: r.width, height: r.height }; };
    const row = document.querySelector(rowSelector);
    // The element above the strip: the status line of the hero on / and
    // /ja/, the heading on /v2/ and /v2/ja/.
    const above = document.querySelector('.home-v3 .v3-status') ?? document.querySelector('h1#_top');
    const release = document.querySelector('.stable-release-link');
    return {
      row: box(row),
      above: box(above),
      h1: box(document.querySelector('h1#_top')),
      release: release && { link: box(release), status: box(release.closest('.v3-status')) },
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
          const home = !route.startsWith('/v2/');
          // The home pages: the line of the CI state, with the badge of
          // the test workflow; /v2/ and /v2/ja/: the strip of every badge.
          const rowSelector = home ? '.project-quality' : '.project-badges';
          const want = home ? projectBadges(ref, 'en').slice(0, 1) : projectBadges(ref, 'en');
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
              assert.ok(Math.abs(m.row.left - m.above.left) < 1 && Math.abs(m.links[0].left - m.above.left) < 1, `${label}: the strip starts at ${m.row.left} and its first badge at ${m.links[0].left}, the preceding status or heading at ${m.above.left}`);
              const gap = m.row.top - m.above.bottom;
              // The compact home release group and the v2 badge strip both
              // use space-4 (16px) after their preceding status or heading.
              assert.ok(Math.abs(gap - 16) < 1, `${label}: ${gap} px above the strip, expected 16`);
              const tops = [...new Set(m.links.map(link => Math.round(link.top)))];
              // A single CI link on the home page. The 2.x documentation
              // column can wrap its full badge strip onto two lines.
              assert.ok(tops.length <= (phone ? 4 : home ? 1 : 2), `${label}: the strip takes ${tops.length} lines at ${width} px`);
              m.links.forEach((link, i) => {
                assert.ok(link.height >= 24, `${label}: badge link ${i} is ${link.height} px high, under 24 (site/DESIGN.md, "Components and interactions")`);
                const next = m.links[i + 1];
                if (!home && next && Math.round(next.top) === Math.round(link.top)) assert.ok(Math.abs(next.left - link.right - 8) < 1, `${label}: ${next.left - link.right} px between badges ${i} and ${i + 1}, not 8`);
              });
              assert.ok(m.scrollWidth <= m.innerWidth + 1, `${label}: no horizontal page scroll`);
              // The heading of an index page takes one line at 1440 px and
              // at most two at 402 px; the English home heading two and
              // three. These are this check's own limits; check-styles.mjs
              // checks the home heading against "Color and typography" in
              // site/DESIGN.md.
              const english = home && route === '/';
              assert.ok(m.h1Lines >= 1 && m.h1Lines <= (phone ? 2 : 1) + (english ? 1 : 0), `${label}: the heading takes ${m.h1Lines} lines at ${width} px`);
              if (home) {
                assert.ok(m.release, `${label}: stable release link`);
                assert.ok(m.release.link.top >= m.release.status.top - 0.5 && m.release.link.bottom <= m.release.status.bottom + 0.5 && m.release.link.right <= width, `${label}: the stable release link stands in the status line`);
              }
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
              const name = `${engineName}-${width}-${route.replaceAll('/', '-').replace(/^-|-$/g, '') || 'home'}-${colorScheme}${failing ? '-failing' : ''}.png`;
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
  console.log(`check-project-badges: ${records.length} states of the strip at Chromium ${patternsFor('chromium')[0].width} px and WebKit ${patternsFor('webkit')[0].width} px with the local stand-ins (/, /ja/, /v2/, /v2/ja/; light, dark, and light with the external images failing): sizes, left edge, the space above the strip, line counts of the strip and the heading, the stable release link in the status line, keyboard order, and the strip's box kept when the images fail`);
}

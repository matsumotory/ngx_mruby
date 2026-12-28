// The focus check (site/DESIGN.md, "Components and interactions"):
// tabbing through each page in Chromium at 1440 by 900 and WebKit at
// 402 by 664 px, every element that takes the focus shows a focus ring (an
// outline of 2 px or more, or one that is not none on a focused text
// field) and is not covered by the fixed header (WCAG 2.4.11): its box
// starts below the header, unless it is in the header or the open menu,
// (and the site's fixed bar "On this page" below 72rem), and the
// element at the center of its first line box is the element
// itself or inside it. The home pages are walked through in both of their
// forms, the film, which has to go to the part whose control has the focus, and
// the parts below each other, and with a card and the list of the asks open,
// which cover the page.
//
// WebKit's default setting moves Tab only between form controls and
// elements with tabindex; Option-Tab (Alt) also moves to links, so WebKit
// gets Alt+Tab, each key held 60 ms.
//
//   node scripts/check-focus.mjs [--dist DIR] [--engine chromium|webkit]
import path from 'node:path';
import { scopedPages } from './lib/ci-pages.mjs';
import { chromium, webkit } from 'playwright';
import { serve } from './lib/serve.mjs';
import { patternsFor } from './lib/patterns.mjs';
import { allowFilm, isFilm, lightsAreOn } from './lib/home-film.mjs';

const SITE = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
export const PAGES = ['/', '/ja/', '/concepts/request-phases/', '/ja/concepts/request-phases/', '/reference/directives/'];
const HOME = ['/', '/ja/'];
const MAX_TABS = 120;

function args() {
  const a = process.argv.slice(2);
  const out = { dist: path.join(SITE, 'dist'), engines: ['chromium', 'webkit'] };
  for (let i = 0; i < a.length; i++) {
    if (a[i] === '--dist') out.dist = path.resolve(a[++i]);
    else if (a[i] === '--engine') out.engines = [a[++i]];
    else throw new Error(`unknown argument ${a[i]}`);
  }
  out.pages = scopedPages(out.dist) ?? PAGES;
  return out;
}

// Runs in the page: the state of the focused element.
function focused() {
  const el = document.activeElement;
  if (!el || el === document.body) return null;
  const name = `${el.tagName.toLowerCase()}${el.id ? `#${el.id}` : ''}${el.classList[0] ? `.${el.classList[0]}` : ''} "${(el.textContent ?? '').trim().slice(0, 30)}"`;
  // A radio button of the home pages is not drawn: the ring is around its name or its sample.
  const isUndrawn = el.matches('input[type="radio"]') && getComputedStyle(el).opacity === '0';
  const cs = getComputedStyle(el), drawn = isUndrawn ? [el.closest('label'), ...el.parentElement.querySelectorAll('input ~ *')].map((part) => getComputedStyle(part)) : [cs];
  const isRing = ({ outlineStyle, outlineWidth, outlineColor }) => outlineStyle !== 'none' && parseFloat(outlineWidth) >= 2 && !/^rgba\(.*, 0\)$|\/ 0\)$/.test(outlineColor);
  const ring = drawn.some(isRing);
  const r = el.getBoundingClientRect();
  const header = document.querySelector('header.header, .home-header');
  // The fixed header, and below 72rem the site's fixed "On this page" bar
  const toc = document.querySelector('mobile-site-toc nav');
  const fixedBottom = (e) => (e && getComputedStyle(e).position === 'fixed' && e.getClientRects().length ? e.getBoundingClientRect().bottom : 0);
  const isOnCard = !!el.closest('.card');
  const hb = isOnCard ? 0 : Math.max(header ? header.getBoundingClientRect().bottom : 0, fixedBottom(toc));
  const inChrome = !!el.closest('header.header, .home-header, .sidebar-pane, dialog, .site-skip-link, .site-menu-button, mobile-site-toc');
  const visible = r.width > 0 && r.height > 0;
  let covered = '';
  // The film shows a part as far as its moment has come.
  let shown = 1;
  for (let part = el; part && !isUndrawn; part = part.parentElement) shown *= Number(getComputedStyle(part).opacity);
  if (shown < 0.95) covered = `it is shown to ${Math.round(shown * 100)} %`;
  if (visible && !inChrome) {
    // An element taller than the screen below the header (a table that
    // scrolls in its own box) only needs a part below the header; any
    // other element starts below it
    const tall = r.height > innerHeight - hb;
    if (tall ? r.bottom <= hb : r.top < hb - 0.5) covered = `its top at ${r.top.toFixed(0)} px is under the header, which ends at ${hb.toFixed(0)} px`;
    // A link that wraps has one box per line: the center of its first box
    const first = el.getClientRects()[0] ?? r;
    const cx = Math.min(Math.max(first.left + first.width / 2, 0), innerWidth - 1);
    const cy = Math.min(Math.max(Math.max(first.top, tall ? hb + 1 : first.top) + Math.min(first.height, 40) / 2, 0), innerHeight - 1);
    const at = document.elementFromPoint(cx, cy);
    if (!covered && at && at !== el && !el.contains(at)) covered = `the element at its center is ${at.tagName.toLowerCase()}${at.className && typeof at.className === 'string' ? `.${at.className.split(' ')[0]}` : ''}`;
  }
  return { name, ring, outline: `${cs.outlineStyle} ${cs.outlineWidth}`, covered, visible, key: `${name}@${Math.round(r.top + scrollY)}:${Math.round(r.left)}` };
}

async function main() {
  const opt = args();
  const server = await serve(opt.dist);
  const failures = [];
  let stops = 0;
  for (const engineName of opt.engines) {
    const browser = await { chromium, webkit }[engineName].launch();
    const key = engineName === 'webkit' ? 'Alt+Tab' : 'Tab';
    for (const page of opt.pages) {
      for (const size of patternsFor(engineName)) {
        const context = await browser.newContext({ viewport: size }), isHome = HOME.includes(page);
        const tab = await context.newPage();
        if (isHome) await allowFilm(tab);
        const load = async () => {
          await tab.goto(server.url + page, { waitUntil: 'load' });
          await tab.evaluate(() => document.fonts.ready);
        };
        const tag = `${page} ${engineName} ${size.width}x${size.height}`;
        const walk = async (where, least = 5) => {
          const seen = new Set();
          let count = 0;
          for (let i = 0; i < MAX_TABS; i++) {
            await tab.keyboard.press(key, { delay: 60 });
            let f = await tab.evaluate(focused);
            // The film goes to the part whose control has the focus, and shows it.
            for (let wait = 0; f?.covered && wait < 20; wait++) {
              await tab.waitForTimeout(150);
              f = await tab.evaluate(focused);
            }
            if (!f) {
              if (i > 0) break;
              continue;
            }
            if (seen.has(f.key)) break;
            seen.add(f.key);
            if (!f.visible) continue;
            count++;
            if (!f.ring) failures.push(`${where}: ${f.name}: no focus ring (outline ${f.outline})`);
            if (f.covered) failures.push(`${where}: ${f.name}: covered: ${f.covered}`);
          }
          if (count < least) failures.push(`${where}: only ${count} element(s) took the focus by ${key}`);
          stops += count;
        };
        await load();
        if (isHome) {
          await lightsAreOn(tab);
          if (!await isFilm(tab)) throw new Error(`${tag}: a home page without its film`);
        }
        await walk(tag);
        if (isHome) {
          await tab.emulateMedia({ reducedMotion: 'reduce' });
          await load();
          if (await isFilm(tab)) throw new Error(`${tag}: a home page with its film under reduced motion`);
          await walk(`${tag} in parts`);
          for (const [what, press, least] of [['card', '.topics button', 4], ['list', '.home-header .pill', 8]]) {
            await load();
            await tab.evaluate((button) => document.querySelector(button).click(), press);
            // ask.js has put the focus on the card when nothing behind it can be reached.
            await tab.waitForFunction(() => document.querySelector('.card:popover-open') && document.querySelector('main').inert);
            await tab.evaluate(() => { // From the start of the card, before its first button
              const paper = document.querySelector('.card:popover-open .paper');
              paper.tabIndex = -1;
              paper.focus();
            });
            await walk(`${tag} ${what} open`, least);
          }
        }
        await context.close();
      }
    }
    await browser.close();
  }
  await server.close();
  for (const f of failures) console.log(f);
  const summary = `${stops} focus stops on ${opt.pages.length} pages in ${opt.engines.join(' and ')} at ${opt.engines.flatMap(patternsFor).map((s) => `${s.width}x${s.height}`).join(' and ')}`;
  if (failures.length) {
    console.log(`check-focus: ${failures.length} failure(s); ${summary}`);
    process.exit(1);
  }
  console.log(`check-focus: ok; ${summary}, each with a focus ring of 2 px or more and not covered by the header`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});

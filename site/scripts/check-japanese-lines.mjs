// The browser checks of the Japanese pages of step 5 (docs/proposals/site.md,
// section 6; 4.4 and 4.9), in Chromium and WebKit (Playwright), on every
// page under /ja/ that comes from a Japanese source (generated/pages.json),
// except the home page, whose heading check-styles.mjs checks, in the light
// theme, in the two patterns of lib/patterns.mjs: PC at full screen (1440 by
// 900 px in Chromium) and iPhone Safari (402 by 664 px in WebKit):
//
// - at 1440 px, at most 40 Japanese characters (kana, kanji and full-width
//   punctuation) on a line of body text (4.4, "Measure");
// - at 1440 px, the line height of body text 1.75 to 2.0 times its font
//   size (4.4, "Line height");
// - a documentation title (h1) on at most two lines at 402 px; the home
//   heading on at most three lines, at the shared readable 30px size;
// - at 402 px, the right edge of Japanese text blocks of two or more lines:
//   the longest line ends less than 2 em from the block's right edge; an h2
//   takes at most two lines and its longest line ends less than 6 em from
//   the edge (4.9). When the longest line ends 2 em or more from the edge,
//   the block passes if each line other than the last that ends that far
//   is followed by a line whose first unit did not fit: the gap is smaller
//   than the width of that unit plus 1 em. The unit is an opening bracket
//   or a quote, a Latin name up to a space, a Japanese character or its
//   first break opportunity (after a solidus or a hyphen inside a word, or
//   ? or !, before a letter), and the closing punctuation after it; a name
//   is a word and does not break inside (JLREQ 3.2.6). The blocks that pass
//   this way are counted and printed. Gaps that kana, kanji, keep-all,
//   <wbr>, nowrap or a line break leave fail. When another line of the
//   block reaches the edge, the block passes, and its gaps of 2 em or more
//   in the middle are counted, with those that the unit after them
//   explains (--middle prints the others);
// - at 402 px, no line break between two letters, digits or underscores of
//   a Latin name in inline code or a link that fits its block (4.4); the
//   breaks inside names wider than their block are counted;
// - at 402 px, the lines that start with a closing bracket or a dividing
//   or closing punctuation mark of Japanese (JLREQ 3.1.7), which a long
//   name before them can push to the start of a line, are counted and
//   printed, not failed;
// - in both patterns, no heading (h1 to h4) whose last line holds one or
//   two characters (the owner's rule for titles; the owner decided on
//   2026-11-27 that it no longer applies to paragraphs, list items,
//   captions, table cells, definitions or the notice);
// - in both patterns, every diagram label is 14 px or more and its text
//   stays inside its place (3.5);
// - the notice above an English page under /ja/ (FallbackContentNotice.astro):
//   on one page of each kind of notice, its last line and, at 402 px, its
//   right edge.
//
//   node scripts/check-japanese-lines.mjs [--dist DIR] [--manifest FILE] [--engine chromium|webkit] [--ja-face noto|hiragino] [--pages /ja/a/,/ja/b/ | --v2-ja]
//
// The runtime prefers system Japanese fonts, with served Noto Sans JP as
// a fallback. Use --ja-face noto to select it, or --ja-face hiragino for
// Hiragino Sans on macOS. --pages limits the run to the
// pages named; --v2-ja runs every Japanese page of the 2.x build under
// /v2/ja/. A 2.x page under /v2/ja/ other than the release notes shows the
// English page with the notice v2-english (FallbackContentNotice.astro):
// as on the English fallback pages of 3.x, only its notice is measured,
// not its English headings and text.
//
// --engine runs one engine, and so its pattern only. It exits 1 and lists
// every failure by page, engine, size and element.
import fs from 'node:fs';
import path from 'node:path';
import { chromium, webkit } from 'playwright';
import { serve } from './lib/serve.mjs';
import { PC, PHONE, patternsFor } from './lib/patterns.mjs';
import { GENERATED_REFERENCE, japaneseNoticePages, loadManifest, manifestFile, NOT_TRANSLATED_YET } from './lib/site.mjs';

const SITE = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const JA_FACES = {
  noto: { name: 'Noto Sans JP', css: '"Noto Sans JP Variable", "Noto Sans JP"' },
  hiragino: { name: 'Hiragino Sans', css: '"Hiragino Sans"' },
};

// The release notes in Japanese, longer than any other page, still have
// headings with a last line of one or two characters and table cells with
// long names that end far from the right edge. The 2.x notes come from master as released
// (2.7.4 included), and their heading 「アップグレードの前に読む挙動の変更」
// takes two lines at 402 px. Their failures are printed as notes until a
// rewrite takes a page out of this list: for a 2.x page, a pull request to
// master and the merge of master into next; for 3.0.0, the pull request of
// step 5. Every other Japanese page fails.
const NOTES_ONLY = ['/ja/releases/v2.7.1/', '/ja/releases/v2.7.2/', '/ja/releases/v2.7.3/', '/ja/releases/v2.7.4/', '/ja/releases/v3.0.0/'];

function args() {
  const a = process.argv.slice(2);
  const out = { dist: path.join(SITE, 'dist'), manifest: manifestFile, engines: ['chromium', 'webkit'], pages: null };
  for (let i = 0; i < a.length; i++) {
    if (a[i] === '--dist') out.dist = path.resolve(a[++i]);
    else if (a[i] === '--manifest') out.manifest = path.resolve(a[++i]);
    else if (a[i] === '--engine') out.engines = [a[++i]];
    else if (a[i] === '--pages') out.pages = a[++i].split(',').filter(Boolean);
    else if (a[i] === '--v2-ja') out.v2ja = true;
    else if (a[i] === '--middle') out.middle = true;
    else if (a[i] === '--ja-face' && Object.hasOwn(JA_FACES, a[i + 1])) {
      out.face = JA_FACES[a[++i]];
    } else {
      console.error(`check-japanese-lines: unknown argument ${a[i]}`);
      process.exit(2);
    }
  }
  return out;
}

// Runs in the page: returns a list of failures and counts.
function inspect(cfg) {
  const fails = [];
  const counts = { blocks: 0, lines: 0, labels: 0, maxChars: 0, nameGaps: 0, lineStarts: 0, nameBreaks: 0, middleGaps: 0, middleExplained: 0, middleBound: 0, middleKinsoku: 0, middleMore: 0, middleOthers: [] };
  const name = (el) => {
    let s = el.tagName.toLowerCase();
    if (el.id) s += `#${el.id}`;
    const cls = [...el.classList].filter((c) => !c.startsWith('astro-')).slice(0, 2);
    if (cls.length) s += `.${cls.join('.')}`;
    return s;
  };
  const snippet = (el) => el.textContent.trim().replace(/\s+/g, ' ').slice(0, 30);
  // The lines of the block, so that a failure in CI shows where the runner
  // broke them (its font rendering differs from that of other systems)
  const fail = (el, what) => fails.push(`${name(el)}: ${what}: "${snippet(el)}..." lines: ${lines(el).map((l) => `[${l.text.trim()}]`).join(' ')}`);
  const visible = (el) => {
    const cs = getComputedStyle(el);
    if (cs.visibility === 'hidden' || cs.display === 'none') return false;
    if (el.closest('.sr-only, [hidden], template')) return false;
    return el.getClientRects().length > 0;
  };
  const JA = /[　-〿぀-ヿ㐀-鿿豈-﫿＀-￯]/;
  const lines = (el) => {
    const out = new Map();
    const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
    const range = document.createRange();
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      if (n.parentElement.closest('.sr-only, svg')) continue;
      for (let i = 0; i < n.length; i++) {
        range.setStart(n, i);
        range.setEnd(n, i + 1);
        const r = range.getClientRects()[0];
        if (!r || r.width === 0) continue;
        const top = Math.round(r.top + r.height / 2);
        const key = [...out.keys()].find((k) => Math.abs(k - top) < r.height / 2) ?? top;
        const line = out.get(key) ?? { right: -Infinity, text: '', chars: [] };
        line.text += n.data[i];
        line.right = Math.max(line.right, r.right);
        line.chars.push({ c: n.data[i], left: r.left, right: r.right });
        out.set(key, line);
      }
    }
    return [...out.values()];
  };
  // The gap at the right edge: the longest line ends less than limit em
  // from the edge, or every line that ends that far, other than the last,
  // is followed by a line whose first unit did not fit: the gap is smaller
  // than the width of that unit plus 1 em (4.9, "Right edge"). The unit is
  // what the browser had to move whole: from the first character of the
  // next line, with an opening bracket or a quote before a name (they do not
  // end a line, JLREQ 3.1.8), through a Latin name up to its end, and the
  // closing brackets and punctuation after it (they do not start a line,
  // 3.1.7). A name ends at a space, at a Japanese character, or at its first
  // break opportunity (UAX #14): after a solidus followed by a letter or a
  // digit (test/ of test/conf/a.conf), after a hyphen inside a word that is
  // not followed by a digit (--enable- of --enable-dynamic, ctx-), and after
  // ? or ! followed by a letter. It does not end at ( [ " ' or a full stop,
  // which UAX #14 keeps with what comes before them. Gaps that kana, kanji,
  // keep-all, <wbr>, nowrap or a line break leave before a narrower unit
  // fail. A name that UAX #14 binds to the kana before it (の.github/,
  // 、.waitpid) starts the next line with that kana, and its gap fails too.
  const OPENER = /^[(\[{"'`<「『（［｛〔【〈《]$/;
  const CLOSER = /^[)\]}"'>,.;:、。，．）」』】〕〉》］｝・：；！？]$/;
  const LINE_START = /^[、。，．）」』】〕〉》］｝・：；！？]/;
  const WORD = /^[A-Za-z0-9_]$/;
  const unitWidth = (line) => {
    const cs = line.chars;
    let i = 0;
    while (i < cs.length && /\s/.test(cs[i].c)) i++;
    const from = i;
    if (i < cs.length && OPENER.test(cs[i].c)) i++;
    const nameFrom = i;
    while (i < cs.length && !/\s/.test(cs[i].c) && !JA.test(cs[i].c)) {
      const c = cs[i].c;
      const before = cs[i - 1]?.c ?? '';
      i++;
      const next = cs[i]?.c ?? '';
      if (c === '/' && /^[A-Za-z0-9]$/.test(next)) break;
      if (c === '-' && WORD.test(before) && next && next !== '-' && !/^[0-9\s]$/.test(next)) break;
      if ((c === '?' || c === '!') && /^[A-Za-z]$/.test(next)) break;
    }
    if (i === nameFrom) return 0;
    while (i < cs.length && CLOSER.test(cs[i].c)) i++;
    return cs[i - 1].right - cs[from].left;
  };
  // A Japanese character with the characters after it that do not start a
  // line (small kana, the prolonged sound mark, closing punctuation; JLREQ
  // 3.1.7), and a name that UAX #14 binds to them (no break before a full
  // stop, a quote or a hyphen, LB13, LB19 and LB21): the unit that a line starting with Japanese
  // had to move. Used to explain gaps in the middle of a block.
  const NO_START = /^[ぁぃぅぇぉっゃゅょゎゕゖァィゥェォッャュョヮヵヶㇰ-ㇿーゝゞヽヾ々・、。，．）」』】〕〉》］｝：；！？]$/;
  const jaUnit = (line) => {
    const cs = line.chars;
    let i = 0;
    while (i < cs.length && /\s/.test(cs[i].c)) i++;
    if (i >= cs.length || !JA.test(cs[i].c)) return { width: 0 };
    const from = i++;
    while (i < cs.length && NO_START.test(cs[i].c)) i++;
    let bound = false;
    if (i < cs.length && /^[."'#-]$/.test(cs[i].c)) {
      bound = true;
      const rest = unitWidth({ chars: cs.slice(i) });
      if (rest) return { width: cs[i].left + rest - cs[from].left, bound };
    }
    return { width: cs[i - 1].right - cs[from].left, bound, kinsoku: i - from > 1 };
  };
  const edge = (el, ls, right, limit, fsz) => {
    for (const l of ls.slice(1)) if (LINE_START.test(l.text.trimStart())) counts.lineStarts++;
    const gap = right - Math.max(...ls.map((l) => l.right));
    const wide = ls.slice(0, -1).map((l, i) => [right - l.right, ls[i + 1]]).filter(([g]) => g >= limit * fsz);
    if (gap < limit * fsz) {
      // Another line reaches the edge, so the block passes; its gaps in the
      // middle are counted, with those that the unit after them explains
      for (const [g, next] of wide) {
        counts.middleGaps++;
        const ja = jaUnit(next);
        if (g < unitWidth(next) + fsz) counts.middleExplained++;
        else if (ja.bound && g < ja.width + fsz) counts.middleBound++;
        else if (ja.kinsoku && g < ja.width + fsz) counts.middleKinsoku++;
        else if (counts.middleOthers.length < 60) counts.middleOthers.push(`${Math.round(g)} px before "${next.text.trim().slice(0, 16)}" in ${name(el)}: "${snippet(el)}"`);
        else counts.middleMore++;
      }
      return null;
    }
    if (wide.length && wide.every(([g, next]) => g < unitWidth(next) + fsz)) {
      counts.nameGaps++;
      return null;
    }
    return gap;
  };
  // A page that shows an English page under /ja/: only its Japanese notice
  if (cfg.noticeOnly) {
    const notice = document.querySelector('[data-notice]');
    if (!notice) return { fails: ['the page has no [data-notice]'], counts };
    const ls = lines(notice);
    counts.lines += ls.length;
    if (cfg.phone && ls.length >= 2) {
      const box = notice.getBoundingClientRect();
      const fsz = parseFloat(getComputedStyle(notice).fontSize);
      const gap = edge(notice, ls, box.right - parseFloat(getComputedStyle(notice).paddingRight), 2, fsz);
      if (gap !== null) fail(notice, `the longest line ends ${gap.toFixed(1)} px from the right edge, 2 em (${2 * fsz} px) or more`);
    }
    return { fails, counts };
  }
  const content = document.querySelector('.site-markdown-content');
  if (!content) return { fails: ['the page has no .site-markdown-content'], counts };
  // Body text: paragraphs and list items outside code, diagrams, tables
  // and samples; captions (p.caption) have the caption size and line height
  const body = [...content.querySelectorAll('p:not(.caption), li')].filter((el) => visible(el) && !el.closest('.expressive-code, figure, table, .not-content') && !el.querySelector('p, ul, ol'));
  if (cfg.pc) {
    for (const el of body) {
      for (const l of lines(el)) {
        const n = [...l.text].filter((c) => JA.test(c)).length;
        counts.maxChars = Math.max(counts.maxChars, n);
        if (n > 40) fail(el, `a line of ${n} Japanese characters, over 40`);
      }
      const cs = getComputedStyle(el);
      const ratio = parseFloat(cs.lineHeight) / parseFloat(cs.fontSize);
      if (!(ratio >= 1.749 && ratio <= 2.001)) fail(el, `line height ${cs.lineHeight} at ${cs.fontSize}, ${ratio.toFixed(3)} times, outside 1.75 to 2.0`);
    }
  }
  // The page title
  const h1 = document.querySelector('h1#_top');
  if (!h1) fails.push('the page has no h1#_top');
  else if (cfg.phone) {
    const n = lines(h1).length;
    const limit = h1.closest('.home-v3') ? 3 : 2;
    if (n > limit) fail(h1, `the page title takes ${n} lines at ${cfg.width} px, over ${limit}`);
  }
  // The right edge at the phone width (4.9)
  if (cfg.phone) {
    for (const el of content.querySelectorAll('p, li, figcaption, figcaption > span, td, th, dd, h2')) {
      if (!visible(el) || el.closest('.expressive-code, .diagram-grid') || el.querySelector('p, ul, ol')) continue;
      if (getComputedStyle(el).display === 'flex') continue;
      if (!JA.test(el.textContent)) continue;
      const ls = lines(el);
      if (ls.length < 2) continue;
      counts.blocks++;
      const box = el.getBoundingClientRect();
      const pad = parseFloat(getComputedStyle(el).paddingRight);
      const fsz = parseFloat(getComputedStyle(el).fontSize);
      if (el.tagName === 'H2') {
        const gap = box.right - pad - Math.max(...ls.map((l) => l.right));
        if (ls.length > 2) fail(el, `a Japanese h2 of ${ls.length} lines at ${cfg.width} px, over 2`);
        if (gap >= 6 * fsz) fail(el, `the longest line of a Japanese h2 ends ${gap.toFixed(1)} px from the right edge, 6 em or more`);
      } else {
        const gap = edge(el, ls, box.right - pad, 2, fsz);
        if (gap !== null) fail(el, `the longest line ends ${gap.toFixed(1)} px from the right edge, 2 em (${2 * fsz} px) or more`);
      }
    }
  }
  // A break inside a name that fits the line (4.4): in inline code and the
  // text of links, outside code blocks and figures, at the phone width, a
  // line break between two letters, digits or underscores of a Latin run
  // (characters that are neither spaces nor Japanese) that is no wider than
  // its block. Whatever makes such a break (break-all, line-break: anywhere,
  // <wbr>, U+200B), the reader reads the name as two words.
  if (cfg.phone) {
    const WORD = /[A-Za-z0-9_]/;
    const range = document.createRange();
    for (const el of content.querySelectorAll('code, a')) {
      if (!visible(el) || el.closest('pre, .expressive-code, svg, figure')) continue;
      // Every character in the order of the text, with its box when it has
      // one: a space at the end of a line has none, and a break there is a
      // break between words
      const cs = [];
      const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
      for (let n = walker.nextNode(); n; n = walker.nextNode()) {
        if (el.tagName === 'A' && n.parentElement.closest('code')) continue;
        for (let i = 0; i < n.length; i++) {
          range.setStart(n, i);
          range.setEnd(n, i + 1);
          const r = range.getClientRects()[0];
          cs.push(r && r.width > 0 ? { c: n.data[i], top: r.top + r.height / 2, h: r.height, w: r.width } : { c: n.data[i], top: null, h: 0, w: 0 });
        }
      }
      for (let i = 1; i < cs.length; i++) {
        if (cs[i].top === null || cs[i - 1].top === null) continue;
        if (Math.abs(cs[i].top - cs[i - 1].top) < Math.min(cs[i].h, cs[i - 1].h) / 2) continue;
        if (!WORD.test(cs[i - 1].c) || !WORD.test(cs[i].c)) continue;
        const inRun = (k) => k >= 0 && k < cs.length && !/\s/.test(cs[k].c) && !JA.test(cs[k].c);
        let a = i - 1;
        while (inRun(a - 1)) a--;
        let b = i;
        while (inRun(b + 1)) b++;
        const width = cs.slice(a, b + 1).reduce((t, x) => t + x.w, 0);
        const block = el.parentElement.closest('p, li, td, th, dd, dt, figcaption, h1, h2, h3, h4, h5, h6, div');
        const bs = getComputedStyle(block);
        const room = block.getBoundingClientRect().width - parseFloat(bs.paddingLeft) - parseFloat(bs.paddingRight);
        counts.nameBreaks++;
        if (width <= room) fail(el, `a break inside "${cs.slice(a, b + 1).map((x) => x.c).join('')}", ${width.toFixed(1)} px wide in a block of ${room.toFixed(1)} px, which it fits`);
      }
    }
  }
  // Last lines of one or two characters, of headings only
  for (const el of document.querySelectorAll('main :is(h1, h2, h3, h4)')) {
    if (!visible(el) || el.closest('.expressive-code, .diagram-grid') || el.querySelector('p, ul, ol')) continue;
    const ls = lines(el);
    counts.lines += ls.length;
    if (ls.length < 2) continue;
    const last = ls.at(-1).text.trim();
    if (last.length <= 2) fail(el, `the last line holds "${last}", ${last.length} character(s)`);
  }
  // Diagram labels in both patterns
  {
    for (const label of document.querySelectorAll('figure.diagram .diagram-label')) {
      if (!visible(label)) continue;
      counts.labels++;
      for (const t of [label, ...label.querySelectorAll('*')]) {
        const own = [...t.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim());
        if (own && parseFloat(getComputedStyle(t).fontSize) < 13.95) fail(t, `a diagram label at ${getComputedStyle(t).fontSize}, under 14 px`);
      }
      if (label.scrollWidth > label.clientWidth + 1 || label.scrollHeight > label.clientHeight + 1) fail(label, `a diagram label overflows its place (${label.scrollWidth}x${label.scrollHeight} in ${label.clientWidth}x${label.clientHeight})`);
      const box = label.getBoundingClientRect();
      const range = document.createRange();
      range.selectNodeContents(label);
      for (const r of [...range.getClientRects()].filter((x) => x.width > 0)) {
        if (r.left < box.left - 0.5 || r.right > box.right + 0.5 || r.top < box.top - 0.5 || r.bottom > box.bottom + 0.5) {
          fail(label, 'the text of a diagram label goes outside its place');
          break;
        }
      }
    }
  }
  return { fails, counts };
}

async function main() {
  const opt = args();
  if (opt.face === JA_FACES.hiragino && process.platform !== 'darwin') throw new Error('--ja-face hiragino requires the macOS system font');
  if (!fs.existsSync(path.join(opt.dist, 'index.html'))) {
    console.error(`check-japanese-lines: ${opt.dist} has no index.html: run npm run build first`);
    process.exit(2);
  }
  // --v2-ja: every page of the 2.x build under /v2/ja/ (build-v2.mjs)
  if (opt.v2ja) {
    const root = path.join(opt.dist, 'v2', 'ja');
    if (!fs.existsSync(root)) {
      console.error(`check-japanese-lines: ${root} is missing: run node scripts/build-v2.mjs --tree DIR first`);
      process.exit(2);
    }
    opt.pages = fs.readdirSync(root, { recursive: true }).filter((f) => /(^|\/)index\.html$/.test(f)).map((f) => `/v2/ja/${f.replace(/index\.html$/, '')}`).sort();
  }
  const pages = opt.pages ?? loadManifest(opt.manifest).filter((p) => p.lang === 'ja' && !p.home).map((p) => `/${p.route}/`);
  // One page of each kind of notice (its English text is not measured); with
  // --pages or --v2-ja, the English fallback pages among the pages named, and
  // the 2.x pages among them whose built page has the notice v2-english.
  const v2English = (page) => page.startsWith('/v2/ja/') && fs.readFileSync(path.join(opt.dist, page, 'index.html'), 'utf8').includes('data-notice="v2-english"');
  const noticePages = opt.pages ? [...japaneseNoticePages(opt.pages), ...opt.pages.filter(v2English)] : [GENERATED_REFERENCE[0], NOT_TRANSLATED_YET[0]].filter(Boolean).map((r) => `/ja/${r}/`);
  if (!opt.pages) pages.push(...noticePages);
  if (!pages.length) {
    console.error('check-japanese-lines: no Japanese page to check');
    process.exit(1);
  }
  const server = await serve(opt.dist);
  const failures = [];
  const notes = [];
  let loads = 0;
  let blocks = 0;
  let labels = 0;
  let maxChars = 0;
  let nameGaps = 0;
  let lineStarts = 0;
  let nameBreaks = 0;
  let middleGaps = 0;
  let middleExplained = 0;
  let middleBound = 0;
  let middleKinsoku = 0;
  let middleUnexplained = 0;
  const middleOthers = [];
  for (const engineName of opt.engines) {
    const browser = await { chromium, webkit }[engineName].launch();
    for (const size of patternsFor(engineName)) {
      const context = await browser.newContext({ viewport: size, colorScheme: 'light' });
      for (const page of pages) {
        const tab = await context.newPage();
        const response = await tab.goto(server.url + page, { waitUntil: 'load' });
        if (!response || response.status() !== 200) {
          failures.push(`${page} ${engineName} ${size.width}: answers ${response?.status()}`);
          await tab.close();
          continue;
        }
        if (opt.face) await tab.addStyleTag({ content: `:root { --font-ja-faces: ${opt.face.css} !important; }` });
        await tab.evaluate(() => document.fonts.ready);
        const result = await tab.evaluate(inspect, { width: size.width, phone: size.width === PHONE.width, pc: size.width === PC.width, noticeOnly: noticePages.includes(page) });
        // A note leaves out the lines of its block, which only failures need
        for (const f of result.fails) (NOTES_ONLY.includes(page) ? notes : failures).push(`${page} ${engineName} ${size.width}x${size.height}: ${NOTES_ONLY.includes(page) ? f.replace(/ lines: .*$/, '') : f}`);
        blocks += result.counts.blocks;
        labels += result.counts.labels;
        nameGaps += result.counts.nameGaps;
        lineStarts += result.counts.lineStarts;
        nameBreaks += result.counts.nameBreaks;
        middleGaps += result.counts.middleGaps;
        middleExplained += result.counts.middleExplained;
        middleBound += result.counts.middleBound;
        middleKinsoku += result.counts.middleKinsoku;
        middleUnexplained += result.counts.middleOthers.length + result.counts.middleMore;
        for (const m of result.counts.middleOthers) middleOthers.push(`${page}: ${m}`);
        maxChars = Math.max(maxChars, result.counts.maxChars);
        loads++;
        await tab.close();
      }
      await context.close();
    }
    await browser.close();
  }
  await server.close();
  // One note per page and element, whatever the engine or size
  const distinctNotes = [...new Set(notes.map((n) => n.replace(/^(\S+) \S+ \S+: /, '$1: ')))];
  for (const n of distinctNotes) console.log(`note: ${n}`);
  if (distinctNotes.length) console.log(`check-japanese-lines: ${distinctNotes.length} note(s) on the pages of NOTES_ONLY`);
  for (const f of failures) console.log(f);
  // --middle prints the gaps in the middle of blocks that the unit after
  // them does not explain (not failures, 4.9)
  if (process.argv.includes('--middle')) for (const m of middleOthers) console.log(`middle: ${m}`);
  const summary = `${loads} page loads of ${pages.length} Japanese pages in ${opt.engines.join(' and ')}${opt.face ? ` (${opt.face.name})` : ''} at ${opt.engines.flatMap(patternsFor).map((s) => s.width).join(' and ')} px; ${blocks} blocks of two or more lines measured at ${PHONE.width} px (${nameGaps} of them with a gap before a Latin name at the start of the next line, ${lineStarts} lines that start with closing punctuation, ${nameBreaks} breaks between letters inside names wider than their block; in blocks whose longest line reaches the edge, ${middleGaps} lines other than the last end 2 em or more before it: ${middleExplained} before a Latin unit that did not fit, ${middleKinsoku} before Japanese that does not start a line, ${middleBound} before a name bound to the Japanese before it, ${middleUnexplained} other), ${labels} diagram labels, at most ${maxChars} Japanese characters on a line of body text at 1440 px`;
  if (failures.length) {
    console.log(`check-japanese-lines: ${failures.length} failure(s); ${summary}`);
    // exitCode, not process.exit(): stdout to a pipe (CI) is written
    // asynchronously, and process.exit() dropped the lines still queued
    process.exitCode = 1;
    return;
  }
  console.log(`check-japanese-lines: ok; ${summary}`);
}

main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});

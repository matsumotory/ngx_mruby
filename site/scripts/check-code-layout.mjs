// Owner's code-reading requirement: every line fits without horizontal scrolling.
// Scan all generated pages in the two approved patterns, then stress
// representative code surfaces with 200% text enlargement in those patterns.
// In every condition, a wrapped line of code continues to the right of its
// own text: each continued visual line starts at least half a character
// right of the first character of the line that is not a space, measured
// from the rendered positions ("Code, identifiers and lists that read the
// same on a phone" in site/DESIGN.md). Three kinds of
// line are counted apart and printed, not failed: a line whose first visual
// line holds only its indentation, a line whose indent reached its cap
// (half of the code area), and a break inside a JSON token that site.css
// sets as an inline-block; it prints the narrowest room that a continued
// line leaves for its text. A visual line of spaces only in the middle of a
// wrapped line fails. A code block of an English page has the height
// of the same block on its Japanese page, in both patterns.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { scopedPages, codePageScope } from './lib/ci-pages.mjs';
import path from 'node:path';
import { chromium, webkit } from 'playwright';
import { serve } from './lib/serve.mjs';
import { patternsFor } from './lib/patterns.mjs';
import { examples } from './lib/proxy-examples.mjs';
const site = path.resolve(new URL('..', import.meta.url).pathname);
const dist = path.resolve(process.argv[2] || path.join(site, 'dist'));
const allPages = fs.readdirSync(dist, { recursive: true }).filter(p => /(^|\/)index\.html$/.test(p)).map(p => '/' + p.replace(/index\.html$/, ''));
const representatives = ['/', '/ja/', '/start/', '/ja/start/', '/guides/agent-proxy/', '/ja/guides/agent-proxy/', '/guides/proxy-examples/', '/ja/guides/proxy-examples/', '/v2/', '/v2/ja/', '/v2/reference/ruby/', '/v2/ja/reference/ruby/'];
const {pages,stressPages} = codePageScope(allPages, representatives, scopedPages(dist), process.env.SITE_CI_VERSION);
const failures = [];
let count = 0;
const apart = { blankFirst: 0, capped: 0, jsonToken: 0, room: Infinity };
// The height of each code block of each page, by engine, to compare the
// same block on an English page and on its Japanese page.
const heights = { chromium: new Map(), webkit: new Map() };
let compared = 0;
let otherWidths = 0;
const server = await serve(dist);
const canonical = new Set(Object.values(examples).flatMap(example =>
  [example.nginx.code.trimEnd(), example.ruby.code.trimEnd()]));
async function inspect(page, label, enlarged = false) {
  const result = await page.evaluate((enlarged) => {
    const errors = [];
    for (const el of document.querySelectorAll('pre, .expressive-code .ec-line .code, .home code')) {
      if (!el.getClientRects().length) continue;
      // Inline code can span lines; its parent owns the available width.
      if (getComputedStyle(el).display === 'inline') continue;
      // A line of wrapped code clips horizontally (overflow-x: clip,
      // site.css): the spaces that hang at the end of a visual line are cut
      // there and cannot be scrolled to, but WebKit still counts them in
      // scrollWidth. For such a line, every visible character must lie
      // inside its box; a character beyond it would be cut off.
      if (getComputedStyle(el).overflowX === 'clip') {
        const box = el.getBoundingClientRect();
        const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
        for (let n = walker.nextNode(); n; n = walker.nextNode()) {
          if (!/\S/.test(n.data)) continue;
          const range = document.createRange();
          for (let i = 0; i < n.length; i++) {
            if (/\s/.test(n.data[i])) continue;
            range.setStart(n, i); range.setEnd(n, i + 1);
            const r = range.getClientRects()[0];
            if (r && r.right > box.right + 1) { errors.push(`${el.tagName}.${el.className}: the character ${JSON.stringify(n.data[i])} ends at ${r.right.toFixed(1)}, beyond the clipped line at ${box.right.toFixed(1)}`); break; }
          }
        }
      } else if (el.scrollWidth > el.clientWidth + 1) errors.push(`${el.tagName}.${el.className}: ${el.scrollWidth} > ${el.clientWidth}`);
      if (el.scrollHeight > el.clientHeight + 1) errors.push(`${el.tagName}: vertical clipping`);
    }
    for (const code of document.querySelectorAll('.home-command code')) {
      const frame = code.parentElement.getBoundingClientRect();
      const button = code.parentElement.querySelector('button').getBoundingClientRect();
      const range = document.createRange();
      range.selectNodeContents(code);
      for (const line of range.getClientRects()) {
        if (line.left < frame.left - 1 || line.right > frame.right + 1) errors.push('the command extends beyond its surface');
        if (button.width && line.right > button.left + 1 && line.top < button.bottom && line.bottom > button.top) errors.push('the command runs under its copy button');
      }
    }
    for (const header of document.querySelectorAll('.expressive-code .frame .header')) {
      if (!header.getClientRects().length) continue;
      const frame = header.closest('.frame').getBoundingClientRect();
      const box = header.getBoundingClientRect();
      if (Math.abs(box.left - frame.left) > 1 || Math.abs(box.right - frame.right) > 1) errors.push('code header does not span its frame');
    }
    if (document.documentElement.scrollWidth > innerWidth + 1) errors.push('page overflow');
    // Continued lines of wrapped code
    const apart = { blankFirst: 0, capped: 0, jsonToken: 0, room: Infinity };
    // The width of one character of the code face, once per block: all
    // probes are added before any position is read and removed after, so
    // that the page is laid out once, not once per line.
    const chOf = new Map();
    const probes = [...document.querySelectorAll('.expressive-code pre.wrap')].map(pre => {
      const probe = document.createElement('span');
      probe.textContent = '0';
      probe.style.cssText = 'position: absolute; text-indent: 0; white-space: pre';
      (pre.querySelector('.ec-line .code') ?? pre).append(probe);
      return [pre, probe];
    });
    for (const [pre, probe] of probes) chOf.set(pre, probe.getBoundingClientRect().width);
    for (const [, probe] of probes) probe.remove();
    for (const code of document.querySelectorAll('.expressive-code pre.wrap .ec-line .code')) {
      if (!code.getClientRects().length) continue;
      const style = getComputedStyle(code);
      const lh = parseFloat(style.lineHeight);
      const range = document.createRange();
      range.selectNodeContents(code);
      const visual = [];
      for (const r of [...range.getClientRects()].filter(r => r.width > 0).sort((x, y) => x.top - y.top)) {
        const last = visual[visual.length - 1];
        if (last && r.top - last.top < lh / 2) last.left = Math.min(last.left, r.left);
        else visual.push({ top: r.top, left: r.left });
      }
      if (visual.length < 2) continue;
      // The visual lines that hold text: the runs of characters that are
      // not spaces, measured as ranges. A visual line after the first that
      // holds spaces only reads as an empty line in the middle of the code.
      const texts = new Set();
      const tw = document.createTreeWalker(code, NodeFilter.SHOW_TEXT);
      for (let n = tw.nextNode(); n; n = tw.nextNode()) {
        for (const m of n.data.matchAll(/[^ \t]+/g)) {
          const run = document.createRange();
          run.setStart(n, m.index);
          run.setEnd(n, m.index + m[0].length);
          for (const r of run.getClientRects()) if (r.width > 0) texts.add(visual.findIndex(v => Math.abs(v.top - r.top) < lh / 2));
        }
      }
      for (const [i] of visual.entries()) if (i > 0 && !texts.has(i) && texts.has(0)) errors.push(`a visual line of spaces only in the middle of a wrapped line: ${JSON.stringify(code.textContent.trim().slice(0, 60))}`);
      // The first character that is not a space, and where it is drawn.
      const walker = document.createTreeWalker(code, NodeFilter.SHOW_TEXT);
      let first = null;
      for (let n = walker.nextNode(); n && !first; n = walker.nextNode()) {
        const at = n.data.search(/[^ \t]/);
        if (at >= 0) first = { node: n, at };
      }
      if (!first) continue;
      const one = document.createRange();
      one.setStart(first.node, first.at);
      one.setEnd(first.node, first.at + 1);
      const own = one.getClientRects()[0];
      if (!own) continue;
      const line = visual.findIndex(v => Math.abs(v.top - own.top) < lh / 2);
      if (line > 0) { apart.blankFirst++; continue; }
      const pre = code.closest('pre');
      const ch = chOf.get(pre);
      const pad = parseFloat(style.paddingLeft);
      const box = code.getBoundingClientRect();
      const start = box.left + parseFloat(style.borderLeftWidth) + pad;
      // The hanging indent is the negative text-indent (site.css); it is
      // capped when it is less than the indent that ec.config.mjs gives the
      // line in data-ec-indent.
      const indent = Number(code.parentElement.dataset.ecIndent ?? 0);
      const hang = -parseFloat(style.textIndent);
      const capped = hang < indent * ch - 0.5;
      // The narrow cap of site.css (a code area under 32 characters) is
      // for 200% text and 320 px; at the text size of the patterns, a line
      // that it puts left of its own text fails.
      const narrow = hang < Math.min(indent, 15) * ch - 0.5;
      // The room that a continued line leaves for its text, in characters
      if (pre.dataset.language !== 'json') {
        const right = box.right - parseFloat(style.paddingRight);
        for (const [i, v] of visual.entries()) if (i > 0 && texts.has(i)) apart.room = Math.min(apart.room, (right - v.left) / ch);
      }
      const atoms = [...code.querySelectorAll(':scope > span')].filter(el => getComputedStyle(el).display === 'inline-block' && el.getClientRects().length && el.getBoundingClientRect().height > lh * 1.5);
      for (const v of visual.slice(1)) {
        if (v.left >= own.left + ch / 2 - 0.5) continue;
        if (atoms.some(el => { const r = el.getBoundingClientRect(); return v.top > r.top + lh / 2 && v.top < r.bottom && Math.abs(v.left - r.left) < 1; })) { apart.jsonToken++; continue; }
        if (capped && v.left >= start - 1 && !(narrow && !enlarged)) { apart.capped++; continue; }
        errors.push(`a continued line starts ${(v.left - own.left).toFixed(1)} px from the text of its line, not at least half a character (${(ch / 2).toFixed(1)} px) right of it: ${JSON.stringify(code.textContent.trim().slice(0, 60))}`);
      }
    }
    return { errors, apart };
  }, enlarged);
  for (const key of Object.keys(apart)) apart[key] = key === 'room' ? Math.min(apart[key], result.apart[key] ?? Infinity) : apart[key] + result.apart[key];
  failures.push(...result.errors.map(e => `${label}: ${e}`)); count++;
}
try {
  for (const engine of [chromium, webkit]) {
    const browser = await engine.launch();
    const context = await browser.newContext({ viewport: patternsFor(engine.name())[0], colorScheme: 'dark', ...(engine === chromium ? { permissions: ['clipboard-read', 'clipboard-write'] } : {}) });
    const page = await context.newPage();
    try {
      for (const route of pages) {
        await page.goto(server.url + route);
        await page.evaluate(() => { document.querySelectorAll('details').forEach(el => { el.open = true; }); });
        await inspect(page, `${engine.name()} ${route} ${patternsFor(engine.name())[0].width}`);
        heights[engine.name()].set(route, await page.evaluate(() => [...document.querySelectorAll('.expressive-code pre')].filter(pre => pre.getClientRects().length).map(pre => [pre.closest('.expressive-code').querySelector('.copy button')?.dataset.code ?? pre.textContent, pre.getBoundingClientRect().height, pre.getBoundingClientRect().width])));
      }
      // The same block on an English page and on its Japanese page has the
      // same height: code blocks take one line height and one set of break
      // rules in both languages. A block that is as wide on both pages is
      // compared; a page that puts it in a list and the other not gives it
      // another width.
      for (const [route, blocks] of heights[engine.name()]) {
        const ja = route.replace(/^(\/v2)?\//, '$1/ja/');
        if (route.includes('/ja/') || !heights[engine.name()].has(ja)) continue;
        const left = [...heights[engine.name()].get(ja)];
        for (const [text, height, width] of blocks) {
          const at = left.findIndex(([t]) => t === text);
          if (at < 0) continue;
          const [, other, otherWidth] = left.splice(at, 1)[0];
          if (Math.abs(width - otherWidth) > 0.5) { otherWidths++; continue; }
          compared++;
          if (Math.abs(height - other) > 0.5) failures.push(`${engine.name()} ${route} ${patternsFor(engine.name())[0].width}: a code block is ${height.toFixed(1)} px high here and ${other.toFixed(1)} px on ${ja}: ${JSON.stringify(text.trim().slice(0, 50))}`);
        }
      }
      for (const route of stressPages) for (const { width, height } of patternsFor(engine.name())) for (const enlarged of [false, true]) {
        await page.setViewportSize({ width, height });
        await page.goto(server.url + route);
        await page.evaluate(enlarged => {
          document.querySelectorAll('details').forEach(el => { el.open = true; });
          if (enlarged) {
            const sizes = [...document.querySelectorAll('pre, pre > code, .home code')].map(el => [el, parseFloat(getComputedStyle(el).fontSize)]);
            for (const [el, size] of sizes) el.style.fontSize = `${size * 2}px`;
            for (const [el, size] of sizes) if (Math.abs(parseFloat(getComputedStyle(el).fontSize) - size * 2) > 0.01) throw new Error('code text was not enlarged to 200%');
          }
        }, enlarged);
        await inspect(page, `${engine.name()} ${route} ${width} enlarged=${enlarged}`, enlarged);
        // Keyboard activation and raw clipboard bytes, checked against source
        // files (not merely against the rendered button's own data attribute).
        if ((route === '/guides/proxy-examples/' || route === '/ja/guides/proxy-examples/') && !enlarged && engine === chromium) {
          const sampleButtons = await page.locator('.site-markdown-content .copy button').all();
          assert.equal(sampleButtons.length, 6, 'all six sample blocks receive a keyboard copy check');
          for (const button of sampleButtons) {
            const raw = (await button.getAttribute('data-code')).replaceAll('\x7f', '\n');
            assert.ok(canonical.has(raw), 'sample copy differs from its canonical source');
            await button.focus();
            assert.equal(await button.evaluate(el => el === document.activeElement), true);
            await page.keyboard.press('Enter');
            await page.waitForFunction(async raw => await navigator.clipboard.readText() === raw, raw);
          }
        }
        // URL/token with no convenient word boundary: keep the actual line
        // structure/styles, changing only text in a temporary browser document.
        await page.evaluate(() => {
          const line = document.querySelector('.expressive-code .ec-line .code');
          if (line) line.textContent = 'https://example.invalid/' + 'longtoken'.repeat(40);
        });
        await inspect(page, `${engine.name()} ${route} ${width} long token enlarged=${enlarged}`, enlarged);
      }
    } finally { await context.close(); await browser.close(); }
  }
} finally { await server.close(); }
console.log(`check-code-layout: ${compared} code blocks of English pages compared with the same block on the Japanese page (${otherWidths} left out, as wide as the other page's block is not)`);
console.log(`check-code-layout: wrapped lines counted apart: ${apart.blankFirst} whose first visual line is only indentation, ${apart.capped} continued lines at the cap of the indent, ${apart.jsonToken} continued lines inside a JSON token; the narrowest room for the text of a continued line is ${apart.room.toFixed(1)} characters (JSON blocks left out)`);
const byCondition = {};
for (const f of failures) {
  const key = f.slice(0, f.indexOf(': ')).replace(/ \/\S*/, '');
  byCondition[key] = (byCondition[key] ?? 0) + 1;
}
for (const [key, n] of Object.entries(byCondition)) console.log(`check-code-layout: ${n} failures in ${key}`);
assert.deepEqual(failures, [], `code layout failures (${failures.length}):\n${failures.slice(0, 30).join('\n')}`);
console.log(`check-code-layout: ${count} page conditions; ${pages.length} selected pages, EN/JA where selected, 1440px Chromium / 402px WebKit, 200% code text, long tokens; canonical clipboard and keyboard activation passed`);

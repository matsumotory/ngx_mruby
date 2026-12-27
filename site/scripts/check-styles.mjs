// The browser checks of the styles ("The site" in AGENTS.md),
// on computed styles in Chromium and WebKit (Playwright), for every page of
// PAGES in light and dark, in the two patterns of lib/patterns.mjs: PC at
// full screen (1440 by 900 px in Chromium) and iPhone Safari (402 by
// 664 px in WebKit):
//
// - code blocks: their lines 1.5 times their size in both languages (site/DESIGN.md, "Color and typography");
// - font sizes: every visible text has a size of the scale of its page's
//   language (site/DESIGN.md, "Color and typography"), the roles take their size, and nothing is below 14 px;
// - colors: every computed text, background, border, outline, decoration,
//   fill and stroke color is a token value of the palette or transparent,
//   code blocks and diagrams included (site/DESIGN.md, "Color and typography"); the colors in the style
//   attributes of highlighted spans are code colors, text or text-muted;
//   in dark, no color is #000000 and surface is lighter than bg (site/DESIGN.md, "Color and typography");
// - monospace only where site/DESIGN.md, "Color and typography" puts it: the numbers of table cells
//   (td.num) are monospace, and no column header (th) is;
// - at 402 px, the text of two cells of numbers side by side in a table
//   row at least --space-4 (16 px) apart;
// - no box-shadow, text-shadow, filter, backdrop-filter or gradient, on any
//   page, and no border on the left or right of a box without one on the
//   other side (site/DESIGN.md, "Color and typography"),
//   also with the search dialog open (while its results load and after
//   they have loaded), with the menu open at 402 px, and on the home pages with
//   the ticket and with a card open, at both widths;
// - margins, paddings, gaps from the set of "Layout" in site/DESIGN.md and radii from the set of
//   site/DESIGN.md, "Components and interactions", {0, 4, 8, 999} (computed values
//   through the CSS Typed OM, so that auto and percentages stay keywords);
// - durations of site/DESIGN.md, "Components and interactions": 200 ms or less, 0 under prefers-reduced-motion, no
//   animation running after the load;
// - at most 90 characters per line of English body text at 1440 px (site/DESIGN.md, "Color and typography");
// - the header (site/DESIGN.md, "Components and interactions"), in English and Japanese:
//   its items, each on one line, inside its content box, without overlap;
// - no horizontal scroll of the page (site/DESIGN.md, "Components and interactions"), and at 402 px every text block
//   and the ring before h2 at least 20 px from both edges (site/DESIGN.md, "Layout");
// - the home pages in both of their forms, the film and, under reduced motion,
//   the parts below each other: in their own palette, whatever the theme is
//   (site/DESIGN.md, "Color and typography"), whose colors may let the picture
//   through, with the sizes that home.css gives their words, and each heading
//   in the lines that text.mjs gives it. Their painted layers ([data-paint])
//   are pictures and are not measured; check-home.mjs sees that they hold no
//   word. Their words stand where the pictures leave room for them, not in steps
//   of "Layout". What moves when a reader presses something has the times of
//   check-css.mjs;
// - the footer spans the viewport and has the common inner width; prose and
//   top-level code in the docs stay within the same 42.5rem measure;
// - at 402 px the right edge of Japanese text blocks (site/DESIGN.md, "Layout"), and on English
//   blocks no computed text-wrap pretty or balance (site/DESIGN.md, "Color and typography");
// - in both patterns, no heading (h1 to h4) whose last line holds only one
//   or two characters (the owner's rule for titles; since 2026-11-27 it
//   does not apply to paragraphs, list items, captions or table cells);
// - diagrams (site/README.md, "Diagrams and samples"): the drawing and its labels have role="img" and an
//   aria-label, the caption is outside them, the
//   drawings are hidden from screen readers and hold no text, every label
//   is HTML text of 14 px or more that stays inside its place, and the
//   figure fits the screen below the header in both patterns;
// - with JavaScript off, the OS setting chooses the theme (site/DESIGN.md, "Color and typography").
//
//   node scripts/check-styles.mjs [--dist DIR] [--engine chromium|webkit] [--ja-face noto|hiragino] [--pages /,/ja/]
//
// --ja-face noto selects the served Noto Sans JP explicitly.
// --ja-face hiragino selects the macOS system font. --engine runs one
// engine and its pattern.
//
// DIR defaults to dist/ (npm run build). It exits 1 and lists every
// failure by page, engine, theme, size and element.
import fs from 'node:fs';
import { scopedPages } from './lib/ci-pages.mjs';
import path from 'node:path';
import { chromium, webkit } from 'playwright';
import { serve } from './lib/serve.mjs';
import { PC, PHONE, patternsFor } from './lib/patterns.mjs';
import { themeColors } from './lib/tokens.mjs';
import { allowedSpanColors } from './lib/code-themes.mjs';
import { allowFilm, isFilm, lightsAreOn } from './lib/home-film.mjs';

const SITE = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');

// The pages that the checks measure: the home pages, pages with a diagram,
// and pages rendered from docs/, in English and Japanese. /ja/docs/ has an h2 with <wbr> (site/DESIGN.md, "Color and
// typography"); the rest are pages of the guides, the reference, the
// concepts, Releases, Security and Contributing.
export const PAGES = ['/', '/ja/', '/concepts/request-phases/', '/ja/concepts/request-phases/', '/reference/directives/', '/guides/install/', '/ja/docs/', '/start/', '/ja/start/', '/guides/mcp-gateway/', '/ja/guides/mcp-gateway/', '/guides/edge-control/', '/ja/guides/edge-control/', '/guides/routing/', '/guides/use-cases/', '/reference/build/', '/reference/ruby/', '/concepts/', '/concepts/filters/', '/concepts/async/', '/concepts/lifetimes/', '/guides/agent-proxy/', '/guides/proxy-examples/', '/ja/guides/proxy-examples/', '/security/', '/security/trust-boundary/', '/contributing/', '/releases/', '/docs/'];
// A last line of one or two characters fails on every page of PAGES.
const LAST_LINE_STRICT = new Set(PAGES);

// The type scale of site/DESIGN.md, "Color and typography": the sizes other than the home page heading, at a
// root size of 16 px. The root stays at 16 px at every width
// (tokens.css, ROOT below: min and max 16), and every size of the scale is compared in rem,
// that is, these values times the root size divided by 16.
const SCALE = {
  en: { h1: 30, h2: 22, h3: 19, body: 17, nav: 15, caption: 14 },
  ja: { h1: 30, h2: 22, h3: 19, body: 17, nav: 15, caption: 14 },
};
// tokens.css keeps the root size at 100%, 16 px at every width; min and max
// of ROOT are both 16, so the expected root is 16 px in both patterns.
const ROOT = { maxWidth: 640, columnEm: 21.875, min: 16, max: 16 };
// site/DESIGN.md, "Layout": --space-1 to --space-9, and 20 px, the narrow gutter of "Layout" in site/DESIGN.md.
const SPACES = [0, 4, 8, 12, 16, 24, 32, 36, 48, 64, 80, 96];
const GUTTER_NARROW = 20;
// The painted layers of the home pages, which are pictures (src/home-page/),
// the letters that a light shows, and what moves when a reader presses
// something, for how many milliseconds (check-css.mjs has the same rules)
const PAINTED = '.home [data-paint]';
const LETTERS = '.home :is(h1, h2) .phrase';
const SMALL_HOME = 20; // px, the largest of the small words of a home page
const MOVES = [['.ticket', 300], ['.card, .paper', 360], ['.says, .handover .ways, .names', 420]];
// The second line of the heading of a scene, which is gray until it is lit
const UNLIT = '[data-film] .scene h2 .phrase:last-child';
// site/DESIGN.md, "Components and interactions": 0 (code), 4 (frames), 8 (controls), 999 (round
// controls)
const RADII = [0, 4, 8, 999];
const JA_FACES = {
  noto: '"Noto Sans JP Variable", "Noto Sans JP"',
  hiragino: '"Hiragino Sans"',
};

function args() {
  const a = process.argv.slice(2);
  const out = { dist: path.join(SITE, 'dist'), engines: ['chromium', 'webkit'], pages: PAGES };
  for (let i = 0; i < a.length; i++) {
    if (a[i] === '--dist') out.dist = path.resolve(a[++i]);
    else if (a[i] === '--pages') {
      out.pages = (a[++i] ?? '').split(',').filter(Boolean);
      if (!out.pages.length || out.pages.some(p => !PAGES.includes(p))) throw new Error('--pages must name one or more pages from PAGES');
    }
    else if (a[i] === '--engine') out.engines = [a[++i]];
    else if (a[i] === '--ja-face' && Object.hasOwn(JA_FACES, a[i + 1])) {
      out.jaFace = a[++i];
    }
    else throw new Error(`unknown argument ${a[i]}`);
  }
  out.pages = scopedPages(out.dist) ?? out.pages;
  return out;
}

// Runs in the page: returns a list of failures.
function inspect(cfg) {
  const fails = [];
  const root = document.documentElement;
  const lang = root.lang === 'ja' ? 'ja' : 'en';
  // The root size that tokens.css gives this screen, and the scale in rem.
  const rootPx = parseFloat(getComputedStyle(root).fontSize);
  const expectedRoot = innerWidth > cfg.root.maxWidth ? cfg.root.min
    : Math.min(Math.max(cfg.root.min, (innerWidth - 2 * cfg.gutterNarrow) / cfg.root.columnEm), cfg.root.max);
  if (Math.abs(rootPx - expectedRoot) > 0.05) fails.push(`:root: font-size ${rootPx}px at ${innerWidth} px, expected ${expectedRoot}px (site/DESIGN.md, "Color and typography")`);
  const rem = rootPx / 16;
  const scale = Object.fromEntries(Object.entries(cfg.scale[lang]).map(([k, v]) => [k, v * rem]));
  const sizes = new Set(Object.values(scale));
  const isHome = !!document.querySelector('.home');
  // The sizes of the home pages depend on the window (src/home-page/home.css).
  const own = Object.fromEntries((isHome ? ['title', 'heading', 'say'] : []).map((size) => {
    const probe = document.createElement('span');
    probe.style.cssText = `position: absolute; font-size: var(--${size})`;
    document.querySelector('.home').append(probe);
    const px = parseFloat(getComputedStyle(probe).fontSize);
    probe.remove();
    return [size, px];
  }));
  const tokens = new Set(cfg.tokens);
  const spans = new Set(cfg.spans);
  const name = (el) => {
    let s = el.tagName.toLowerCase();
    if (el.id) s += `#${el.id}`;
    const cls = [...el.classList].filter((c) => !c.startsWith('astro-')).slice(0, 2);
    if (cls.length) s += `.${cls.join('.')}`;
    const p = el.parentElement;
    return p && p !== document.body ? `${p.tagName.toLowerCase()}${p.classList[0] ? `.${p.classList[0]}` : ''} > ${s}` : s;
  };
  const fail = (el, what) => fails.push(`${name(el)}: ${what}`);
  const visible = (el) => {
    const cs = getComputedStyle(el);
    if (cs.visibility === 'hidden' || cs.display === 'none') return false;
    if (el.closest('.sr-only, [hidden], template')) return false;
    return el.getClientRects().length > 0;
  };
  const hex = (c) => {
    const m = c.match(/^(rgba?|color)\((?:srgb )?([^)]+)\)$/);
    if (!m) return { other: c };
    const [r, g, b, a = '1'] = m[2].split(/[ ,/]+/).filter(Boolean);
    if (parseFloat(a) === 0) return { transparent: true };
    const h = '#' + [r, g, b].map((x) => Math.round(parseFloat(x) * (m[1] === 'color' ? 255 : 1)).toString(16).padStart(2, '0')).join('');
    // On a home page, a color may let the picture behind it through.
    if (parseFloat(a) < 1 && !isHome) return { other: `${h} at alpha ${a}` };
    return { hex: h };
  };
  const checkColor = (el, prop, value, where = '') => {
    const c = hex(value);
    if (c.transparent) return;
    if (prop === 'color' && !where && el.matches(cfg.unlit)) return;
    if (c.other) return fail(el, `${prop}${where} ${c.other} is not a token value`);
    const sharedSyntax = prop === 'color' && el.closest('.expressive-code') && cfg.syntax.includes(c.hex);
    if (!tokens.has(c.hex) && !sharedSyntax) fail(el, `${prop}${where} ${c.hex} is not a token value`);
    if (cfg.theme === 'dark' && c.hex === '#000000') fail(el, `${prop}${where} is #000000 in dark`);
  };
  const all = [document.body, ...document.querySelectorAll('body *')];
  for (const el of all) {
    // Before the test of visibility: a gradient has no box of its own, and
    // the shape that it paints may be anywhere on the page.
    if (/Gradient$/.test(el.tagName)) fail(el, 'an SVG gradient');
    if (el.closest(cfg.painted) || !visible(el)) continue;
    const cs = getComputedStyle(el);
    const isSvg = el instanceof SVGElement;
    // Colors (site/DESIGN.md, "Color and typography")
    for (const [where, style] of [['', cs], ['::before', getComputedStyle(el, '::before')], ['::after', getComputedStyle(el, '::after')]]) {
      if (where && (style.content === 'none' || style.content === 'normal' || style.display === 'none')) continue;
      if (!isSvg && !el.matches('input[type="radio"]')) checkColor(el, 'color', style.color, where); // A radio button has no text.
      checkColor(el, 'background-color', style.backgroundColor, where);
      for (const side of ['top', 'right', 'bottom', 'left']) {
        if (parseFloat(style[`border-${side}-width`]) > 0 && style[`border-${side}-style`] !== 'none') checkColor(el, `border-${side}-color`, style[`border-${side}-color`], where);
      }
      if (style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0) checkColor(el, 'outline-color', style.outlineColor, where);
      if (!isSvg && style.textDecorationLine !== 'none') checkColor(el, 'text-decoration-color', style.textDecorationColor, where);
      // site/DESIGN.md, "Color and typography": no shadow, glow, blur or
      // gradient on any page, the home pages included.
      if (style.boxShadow !== 'none') fail(el, `box-shadow${where} ${style.boxShadow}`);
      if (style.textShadow !== 'none') fail(el, `text-shadow${where} ${style.textShadow}`);
      const bf = style.backdropFilter ?? style.webkitBackdropFilter;
      if (bf && bf !== 'none') fail(el, `backdrop-filter${where} ${bf}`);
      if (style.filter && style.filter !== 'none') fail(el, `filter${where} ${style.filter}`);
      if (/gradient/.test(style.maskImage ?? style.webkitMaskImage ?? '') && !el.matches(cfg.letters)) fail(el, `a gradient as a mask${where}`);
      if (/gradient/.test(style.backgroundImage)) fail(el, `background-image${where} ${style.backgroundImage.slice(0, 80)}`);
      // site/DESIGN.md, "Color and typography": no line on one side of a box
      // only (a bar on the start or end edge of a card, note, quote or
      // marked code line). A rule above or below a block is a separator.
      // The one exception is the rule between the sidebar and the content,
      // a column of the page layout, not a box.
      const sideWidth = (side) => style[`border-${side}-style`] !== 'none' ? parseFloat(style[`border-${side}-width`]) || 0 : 0;
      if (!el.matches('.sidebar-pane')) for (const [side, other] of [['left', 'right'], ['right', 'left']]) {
        if (sideWidth(side) > 0 && sideWidth(other) === 0) fail(el, `border-${side}${where} ${style[`border-${side}-width`]} without a border on the ${other}: a bar on one side`);
      }
    }
    if (isSvg) {
      // An svg and a group paint nothing themselves: their shapes take the color, and are looked at.
      if (!el.matches('svg, g')) for (const p of ['fill', 'stroke']) {
        const v = cs[p];
        if (v && v !== 'none' && !v.startsWith('url(')) checkColor(el, p, v);
      }
      continue;
    }
    // Font sizes (site/DESIGN.md, "Color and typography"): elements with their own text
    const ownText = [...el.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim());
    if (ownText) {
      const fs = parseFloat(cs.fontSize);
      // A size of the scale in rem of the root. Pagefind's UI writes its
      // sizes in px, so inside it the same sizes in px are allowed too; the
      // two differ only at 640 px and below.
      const allowed = new Set([...sizes, ...(el.closest('.pagefind-ui') ? Object.values(cfg.scale[lang]) : [])]);
      for (const size of Object.values(own)) allowed.add(size);
      // Beside its large words, a home page has small ones: what one presses, and the text of an ask.
      const isSmall = isHome && fs >= 13.95 && fs <= cfg.smallHome;
      if (!isSmall && ![...allowed].some((s) => Math.abs(s - fs) < 0.05)) fail(el, `font-size ${fs}px is not a size of the ${lang} scale (${[...allowed].join(', ')})`);
      if (fs < 13.95) fail(el, `font-size ${fs}px is below 14 px`);
    }
    // Spacing and radii (site/DESIGN.md, "Layout", "Components and interactions"), computed values through the Typed OM
    const map = el.computedStyleMap();
    if (!isHome) for (const p of ['margin-top', 'margin-right', 'margin-bottom', 'margin-left', 'padding-top', 'padding-right', 'padding-bottom', 'padding-left', 'row-gap', 'column-gap']) {
      // The site's layout reserves the size of its fixed header, its
      // mobile table of contents and its sidebar with padding: sizes of
      // those elements, not spacing between content.
      if (cfg.layoutOffsets.some(([sel, prop]) => prop === p && el.matches(sel))) continue;
      const v = map.get(p)?.toString() ?? '';
      if (/^(auto|normal)$/.test(v) || v.includes('%')) continue;
      const m = v.match(/^(-?[0-9.]+)px$/);
      if (!m) {
        fail(el, `${p} ${v} is not a length in px`);
        continue;
      }
      const n = Math.abs(parseFloat(m[1]));
      // A step of "Layout" in site/DESIGN.md written in px, or in rem (that step times the root size
      // divided by 16; the root is 16 px at every width, so the two are equal).
      // Expressive Code keeps room for the copy button at the end of each
      // line of a wrapped block: its code padding (--space-4) plus 2rem,
      // 48 px at a root of 16 px.
      const copyRoom = el.matches('.expressive-code .ec-line > .code') && /right$/.test(p) && Math.abs(n - (16 + 2 * rootPx)) < 0.01;
      // The hanging indent of a wrapped line (ec.config.mjs, site.css): the
      // code padding (--space-4) plus a whole number of characters of the
      // code face, the negative text-indent of the line, at most the indent
      // that ec.config.mjs gives the line in data-ec-indent. A count of
      // characters, not a spacing step.
      const wrapIndent = p === 'padding-left' && el.matches('.expressive-code pre.wrap .ec-line > .code') && (() => {
        const k = Number(el.parentElement.dataset.ecIndent ?? 0);
        if (!k) return false;
        const pre = el.closest('pre');
        // The width of a character of every block, measured once with all
        // probes added before any is read: a probe added in the middle of
        // the reads of the styles lays the page out again, which the size
        // containers of the code blocks make slow in Chromium
        if (!window.__codeCh) {
          const probes = [...document.querySelectorAll('.expressive-code pre.wrap')].map((block) => {
            const probe = document.createElement('span');
            probe.textContent = '0';
            probe.style.cssText = 'position: absolute; text-indent: 0; white-space: pre';
            (block.querySelector('.ec-line .code') ?? block).append(probe);
            return [block, probe];
          });
          window.__codeCh = new Map(probes.map(([block, probe]) => [block, probe.getBoundingClientRect().width]));
          for (const [, probe] of probes) probe.remove();
        }
        const ch = window.__codeCh.get(pre);
        const hang = -parseFloat(getComputedStyle(el).textIndent);
        const chars = hang / ch;
        return Math.abs(n - 16 - hang) < 0.5 && Math.abs(chars - Math.round(chars)) < 0.05 && chars <= k + 0.05;
      })();
      const ok = copyRoom || wrapIndent || cfg.spaces.some((s) => Math.abs(s - n) < 0.01 || Math.abs(s * rem - n) < 0.01) || (/(left|right)$/.test(p) && Math.abs(n - cfg.gutterNarrow) < 0.01 && cfg.width <= 640);
      if (!ok) fail(el, `${p} ${v} is not a value of "Layout" in site/DESIGN.md`);
    }
    for (const p of ['border-top-left-radius', 'border-top-right-radius', 'border-bottom-right-radius', 'border-bottom-left-radius']) {
      const v = map.get(p)?.toString() ?? '';
      if (v === '50%') continue;
      const m = v.match(/^([0-9.]+)px$/);
      if (!m || !cfg.radii.some((r) => Math.abs(r - parseFloat(m[1])) < 0.01 || Math.abs(r * rem - parseFloat(m[1])) < 0.01)) fail(el, `${p} ${v} is not 0, 4, 8, 999 px or 50%`);
    }
    // Durations (site/DESIGN.md, "Components and interactions")
    const durations = `${cs.transitionDuration},${cs.animationDuration}`.split(',').map((d) => parseFloat(d) * (d.trim().endsWith('ms') ? 1 : 1000));
    const longest = Math.max(...durations.filter((d) => !Number.isNaN(d)));
    const move = isHome && cfg.moves.find(([selector]) => el.matches(selector));
    const most = cfg.reduced ? 0 : move ? move[1] : 200;
    if (longest > most) fail(el, `a transition or animation of ${longest} ms${cfg.reduced ? ' under reduced motion' : ''}`);
    if (parseFloat(cs.transitionDuration) > 0) {
      for (const tp of cs.transitionProperty.split(',').map((x) => x.trim())) {
        if (!cfg.transitions.includes(tp) && !(move && el.matches('[popover]') && ['display', 'overlay'].includes(tp))) fail(el, `transition-property ${tp} is not one of "Components and interactions" in site/DESIGN.md`);
      }
    }
  }
  // Highlighted spans of Expressive Code (site/DESIGN.md, "Color and typography")
  for (const el of document.querySelectorAll('.expressive-code [style]')) {
    for (const m of el.getAttribute('style').matchAll(/#[0-9a-fA-F]{3,8}\b/g)) {
      if (!spans.has(m[0].toLowerCase())) fail(el, `a highlighted span carries ${m[0]}, not a code color, text or text-muted`);
    }
  }
  if (document.querySelector('.is-terminal')) fail(document.querySelector('.is-terminal'), 'a terminal frame (is-terminal)');
  // Monospace only where site/DESIGN.md, "Color and typography" puts it
  const first = (el) => getComputedStyle(el).fontFamily.split(',')[0].trim().replace(/^["']|["']$/g, '');
  const mono = cfg.mono;
  for (const el of document.querySelectorAll('code, pre, kbd, samp, .site-title, td.num')) {
    if (visible(el) && first(el) !== mono) fail(el, `font-family starts with ${first(el)}, not ${mono}`);
  }
  for (const el of document.querySelectorAll('.site-markdown-content :is(p, li, h1, h2, h3, h4, td:not(.num), th, figcaption), h1#_top, .sidebar-content a, site-toc a, .site-aside__title')) {
    if (visible(el) && !el.closest('pre, code, .expressive-code') && first(el) === mono) fail(el, `font-family starts with the monospace face ${mono}`);
  }
  // Roles of the scale
  const role = (sel, px, what) => {
    for (const el of document.querySelectorAll(sel)) if (visible(el) && Math.abs(parseFloat(getComputedStyle(el).fontSize) - px) > 0.05) fail(el, `${what} at ${getComputedStyle(el).fontSize}, expected ${px}px`);
  };
  if (!isHome) role('h1#_top', scale.h1, 'the page title');
  role('.home h1 .phrase', own.title, 'the home page heading');
  role('.home h2 .phrase', own.heading, 'the heading of a scene');
  role('.says :is(.phrase, input)', own.say, 'what one says to an agent');
  role('.site-markdown-content h2:not(.not-content *)', scale.h2, 'h2');
  role('.site-markdown-content h3:not(.not-content *)', scale.h3, 'h3');
  role('.site-markdown-content > p:not(.caption), .site-markdown-content li > p', scale.body, 'body text');
  role('.expressive-code pre, .site-markdown-content :is(td, th)', scale.nav, 'code blocks and tables');
  role('figcaption, .site-markdown-content p.caption', scale.caption, 'captions');
  // Code blocks: line height 1.5 times their size in both languages
  // (--leading-code, site/DESIGN.md, "Color and typography"); the title row keeps the navigation line height.
  for (const el of document.querySelectorAll('.expressive-code pre')) {
    if (!visible(el)) continue;
    const cs = getComputedStyle(el.querySelector('.ec-line .code') ?? el);
    const ratio = parseFloat(cs.lineHeight) / parseFloat(cs.fontSize);
    if (Math.abs(ratio - 1.5) > 0.01) fail(el, `the lines of a code block are ${ratio.toFixed(3)} times its size, not 1.5 (--leading-code)`);
  }
  // Dark: surface lighter than bg (site/DESIGN.md, "Color and typography")
  if (cfg.theme === 'dark') {
    const lum = (h) => {
      const c = [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
      return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
    };
    const rs = getComputedStyle(root);
    const bg = rs.getPropertyValue('--color-bg-primary').trim();
    const surface = rs.getPropertyValue('--color-bg-tertiary').trim();
    if (!(lum(surface) > lum(bg))) fails.push(`:root: surface ${surface} is not lighter than bg ${bg}`);
  }
  // No horizontal scroll of the page (site/DESIGN.md, "Components and interactions")
  if (document.scrollingElement.scrollWidth > innerWidth) fails.push(`the page scrolls sideways: ${document.scrollingElement.scrollWidth} px wide at ${innerWidth} px`);
  // Lines (site/DESIGN.md, "Color and typography", "Layout")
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
        const line = out.get(key) ?? { chars: 0, right: -Infinity, text: '' };
        line.chars += 1;
        line.text += n.data[i];
        line.right = Math.max(line.right, r.right);
        out.set(key, line);
      }
    }
    return [...out.values()].map((l) => ({ ...l, chars: l.text.trimEnd().length }));
  };
  if (lang === 'en' && cfg.pc) {
    for (const el of document.querySelectorAll('.site-markdown-content :is(p, li)')) {
      if (!visible(el) || el.closest('.expressive-code, .diagram, table')) continue;
      for (const l of lines(el)) if (l.chars > 90) fail(el, `a line of ${l.chars} characters, over 90: "${l.text.slice(0, 40)}..."`);
    }
  }
  if (lang === 'ja' && cfg.phone) {
    for (const el of document.querySelectorAll('.site-markdown-content :is(p, li, figcaption, figcaption > span, td, th), .site-markdown-content h2')) {
      if (!visible(el) || el.closest('.expressive-code, .diagram-grid') || el.querySelector('p, ul, ol')) continue;
      // A row of buttons is not running text
      if (getComputedStyle(el).display === 'flex') continue;
      // A block of Latin text only (such as "server, location" in a table)
      // wraps between words, as English does.
      if (!/[\u3040-\u30ff\u3400-\u9fff]/.test(el.textContent)) continue;
      const ls = lines(el);
      if (ls.length < 2) continue;
      const box = el.getBoundingClientRect();
      const pad = parseFloat(getComputedStyle(el).paddingRight);
      const fsz = parseFloat(getComputedStyle(el).fontSize);
      const gap = box.right - pad - Math.max(...ls.map((l) => l.right));
      if (el.tagName === 'H2') {
        if (ls.length > 2) fail(el, `a Japanese h2 of ${ls.length} lines at ${cfg.width} px, over 2`);
        if (gap >= 6 * fsz) fail(el, `the longest line of a Japanese h2 ends ${gap.toFixed(1)} px from the right edge, 6 em or more`);
      } else if (gap >= 2 * fsz) fail(el, `the longest line ends ${gap.toFixed(1)} px from the right edge, 2 em (${2 * fsz} px) or more: "${el.textContent.trim().slice(0, 30)}..."`);
    }
  }
  // No heading ends with a last line of one or two characters (the rule
  // for titles: fix it by adding or removing a few characters, not by
  // breaking lines). Body text, lists, captions and table cells are not
  // checked (since 2026-11-27, "Decisions" of docs/HANDOFF.md).
  if (cfg.width > 0) {
    for (const el of document.querySelectorAll('main :is(h1, h2, h3, h4)')) {
      if (!visible(el) || el.closest('.expressive-code, .diagram-grid') || el.querySelector('p, ul, ol')) continue;
      const ls = lines(el);
      if (ls.length < 2) continue;
      const last = ls.at(-1).text.trim();
      // A failure on the pages of LAST_LINE_STRICT (every page of PAGES); a
      // page outside it would get a note
      if (last.length <= 2) fails.push(`${cfg.lastLineStrict ? '' : 'note: '}${name(el)}: the last line holds "${last}", ${last.length} character(s): "${el.textContent.trim().slice(0, 30)}..."`);
    }
  }
  // The reading correction covers the paragraphs and reading lists of the
  // configuration guide, in each selected font.
  const readingBlocks = location.pathname === '/ja/guides/proxy-examples/' ? '.site-markdown-content > p, .site-markdown-content > ol > li' : null;
  if (readingBlocks && lang === 'ja') for (const el of document.querySelectorAll(readingBlocks)) {
    if (!visible(el) || el.closest('.expressive-code') || getComputedStyle(el).display === 'flex') continue;
    const ls = lines(el);
    const last = ls.at(-1)?.text.trim() ?? '';
    if (ls.length > 1 && last.length <= 2) fail(el, `the last paragraph line holds "${last}", ${last.length} character(s): "${el.textContent.trim().slice(0, 40)}..."`);
  }
  // English blocks wrap between words; no text-wrap pretty or balance may
  // apply to them (site/DESIGN.md, "Color and typography")
  if (lang === 'en') {
    for (const el of document.querySelectorAll('main :is(p, li, h1, h2, h3, h4, figcaption, td, th, dd, .diagram-label), header :is(a, span)')) {
      if (!visible(el)) continue;
      const tw = `${getComputedStyle(el).textWrapStyle ?? ''} ${getComputedStyle(el).textWrap ?? ''}`;
      if (/pretty|balance/.test(tw)) fail(el, `text-wrap ${tw.trim()} (site/DESIGN.md, "Color and typography")`);
    }
  }
  if (isHome && cfg.width > 0) {
    const large = [...document.querySelectorAll('h1#_top, .scene h2, .says .now')];
    if (large.length !== 5) fails.push(`the home page shows ${large.length} of its title, its three headings and what one says to an agent`);
    for (const el of large) {
      const n = lines(el).length, want = el.querySelectorAll('.phrase').length;
      if (!n || n !== want) fail(el, `the large words take ${n} lines at ${cfg.width} px, not their ${want}`);
      if (el.id === '_top') cfg.counts.homeHeading = n;
    }
  }
  if (cfg.pc || cfg.phone) {
    const footer = document.querySelector(isHome ? '.home-footer' : '.site-footer');
    const inner = isHome ? footer : footer?.querySelector(':scope > .footer-inner');
    if (!inner || footer.closest('main')) fails.push('the footer must have its own outer section, outside main, and its inner content');
    else {
      const outerBox = footer.getBoundingClientRect();
      const innerBox = inner.getBoundingClientRect();
      if (Math.abs(outerBox.left) > 1 || Math.abs(outerBox.right - document.documentElement.clientWidth) > 1) fail(footer, 'the footer does not span the viewport');
      // The home pages have edges of their own, which the header, the words and the footer share.
      const edges = (el) => { const { left, right } = el.getBoundingClientRect(), s = getComputedStyle(el); return [left + parseFloat(s.paddingLeft), right - parseFloat(s.paddingRight)]; };
      if (isHome && edges(footer).some((x, i) => Math.abs(x - edges(document.querySelector('.home-header'))[i]) > 1)) fail(footer, 'the footer content does not have the edges of the header');
      if (!isHome && Math.abs((innerBox.left + innerBox.right) / 2 - innerWidth / 2) > 1) fail(inner, 'the footer content is not centered');
      if (!isHome && cfg.pc && Math.abs(innerBox.width - 1120) > 1) fail(inner, `the footer inner width is ${innerBox.width}px, expected 1120px`);
    }
  }
  if (cfg.pc && !isHome) {
    const content = document.querySelector('.site-markdown-content');
    const maxWidth = 42.5 * rootPx;
    const widths = [];
    for (const el of content?.querySelectorAll(':scope > p:not(.caption), :scope > .expressive-code') ?? []) {
      if (!visible(el)) continue;
      const width = el.getBoundingClientRect().width;
      if (width > maxWidth + 1) fail(el, `the documentation width ${width}px exceeds the prose and code measure of ${maxWidth}px`);
      widths.push(width);
    }
    if (widths.length && Math.max(...widths) - Math.min(...widths) > 1) fail(content, 'prose and top-level code have different measures');
  }
  // Columns of a table at 402 px: the text of two cells of numbers (class
  // num) side by side in a row stays at least --space-4 (16 px) apart, so
  // that the numbers of adjacent columns do not read as one run ("Code,
  // identifiers and lists that read the same on a phone" in
  // site/DESIGN.md).
  if (cfg.phone) {
    const min = parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--space-4'));
    const ink = (el) => {
      const range = document.createRange();
      range.selectNodeContents(el);
      const rs = [...range.getClientRects()].filter((r) => r.width > 0);
      return rs.length ? { left: Math.min(...rs.map((r) => r.left)), right: Math.max(...rs.map((r) => r.right)) } : null;
    };
    for (const tr of document.querySelectorAll('.site-markdown-content table tr')) {
      if (!visible(tr)) continue;
      const cells = [...tr.children];
      for (let i = 0; i + 1 < cells.length; i++) {
        if (!cells[i].classList.contains('num') || !cells[i + 1].classList.contains('num')) continue;
        const left = ink(cells[i]);
        const right = ink(cells[i + 1]);
        if (left && right && right.left - left.right < min - 0.5) fail(cells[i + 1], `the text starts ${(right.left - left.right).toFixed(1)} px after that of the cell before it, under ${min} px (--space-4)`);
      }
    }
  }
  // Gutters of 20 px or more at 402 px (site/DESIGN.md, "Layout"): every text block, outside
  // the boxes that scroll on their own (code blocks, tables), and the ring
  // before h2
  if (cfg.phone) {
    const W = document.documentElement.clientWidth;
    const scrolls = (el) => el.closest('.expressive-code, pre, table, .sidebar-pane, dialog, header.header, .home-header, [popover]');
    for (const el of document.querySelectorAll('main :is(p, li, h1, h2, h3, h4, figcaption, dt, dd, .diagram-label), .site-footer :is(p, a), .home-footer :is(a, span)')) {
      if (!visible(el) || scrolls(el)) continue;
      // The boxes of the text itself (the background of inline code may
      // reach a few pixels further)
      let bad = null;
      const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
      for (let n = walker.nextNode(); n && !bad; n = walker.nextNode()) {
        // A code block inside a list item scrolls on its own, as one
        // outside it does
        if (!n.data.trim() || scrolls(n.parentElement)) continue;
        const range = document.createRange();
        range.selectNodeContents(n);
        // The home pages take back the room that a face leaves before the
        // first letter of a line, so that the letter itself is on the edge.
        const line = n.parentElement.closest('.home .phrase'), taken = line ? parseFloat(getComputedStyle(line).marginLeft) : 0;
        bad = [...range.getClientRects()].find((r) => r.width > 0 && (r.left - taken < 19.5 || r.right > W - 19.5));
      }
      if (bad) fail(el, `text ${bad.left < 19.5 ? `starts ${bad.left.toFixed(1)} px from the left edge` : `ends ${(W - bad.right).toFixed(1)} px from the right edge`}, under the 20 px gutter (site/DESIGN.md, "Layout")`);
    }
    for (const h2 of document.querySelectorAll('.site-markdown-content h2:not(.not-content *)')) {
      if (!visible(h2)) continue;
      const b = getComputedStyle(h2, '::before');
      if (b.content === 'none') continue;
      const left = h2.getBoundingClientRect().left + parseFloat(b.left === 'auto' ? '0' : b.left);
      if (left < 19.5) fail(h2, `the ring before the h2 starts ${left.toFixed(1)} px from the left edge, under 20 px (site/DESIGN.md, "Layout")`);
    }
  }
  // Diagrams (site/README.md, "Diagrams and samples")
  for (const fig of document.querySelectorAll('figure.diagram')) {
    cfg.counts.diagrams = (cfg.counts.diagrams ?? 0) + 1;
    const img = fig.querySelector(':scope > .diagram-grid');
    if (!img || img.getAttribute('role') !== 'img') fail(fig, 'a diagram whose drawing and labels are not in an element with role="img"');
    else if (!(img.getAttribute('aria-label') ?? '').trim()) fail(fig, 'a diagram whose element with role="img" has no aria-label');
    if (!fig.querySelector(':scope > figcaption')) fail(fig, 'a diagram without a caption outside the element with role="img"');
    for (const svg of fig.querySelectorAll('svg')) {
      if (svg.getAttribute('aria-hidden') !== 'true') fail(svg, 'a drawing of a diagram is not hidden from screen readers');
      if (svg.querySelector('text')) fail(svg, 'a drawing of a diagram holds a <text> element');
    }
    const labels = [...fig.querySelectorAll('.diagram-label')].filter(visible);
    if (!labels.length) fail(fig, 'a diagram without visible labels');
    for (const label of labels) {
      cfg.counts.labels = (cfg.counts.labels ?? 0) + 1;
      if (label.closest('svg')) fail(label, 'a diagram label inside the drawing');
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
    if (cfg.phone || cfg.pc) {
      const header = document.querySelector('header.header')?.getBoundingClientRect().height ?? 0;
      // The drawing with its labels, without the caption below it
      const cap = fig.querySelector('figcaption');
      const grid = fig.getBoundingClientRect().height - (cap ? cap.getBoundingClientRect().height + parseFloat(getComputedStyle(cap).marginTop) : 0);
      if (grid > innerHeight - header) fail(fig, `the diagram is ${grid.toFixed(0)} px high without its caption, more than the ${innerHeight - header} px of the screen below the header (site/README.md, "Diagrams and samples")`);
    }
  }
  return { fails, counts: cfg.counts };
}

function shadowsOnly(painted) {
  const fails = [];
  const els = [document.documentElement, document.body, ...document.querySelectorAll('body *')].filter((el) => !el.closest(painted));
  for (const el of els) {
    for (const where of ['', '::before', '::after', '::backdrop']) {
      if (where === '::backdrop' && el.tagName !== 'DIALOG') continue;
      const s = getComputedStyle(el, where || null);
      const bf = s.backdropFilter ?? s.webkitBackdropFilter;
      const tag = `${el.tagName.toLowerCase()}${el.id ? '#' + el.id : ''}${el.classList[0] ? '.' + el.classList[0] : ''}${where}`;
      if (s.boxShadow !== 'none') fails.push(`${tag}: box-shadow ${s.boxShadow}`);
      if (s.textShadow !== 'none') fails.push(`${tag}: text-shadow ${s.textShadow}`);
      if (bf && bf !== 'none') fails.push(`${tag}: backdrop-filter ${bf}`);
      if (/gradient/.test(s.backgroundImage)) fails.push(`${tag}: background-image holds a gradient`);
    }
  }
  return fails;
}

// site/DESIGN.md, "Components and interactions": the header in both
// patterns, on English and Japanese pages with and without the sidebar. Its
// items are on one line, inside the header's content box and apart from
// their neighbours: at 1440 px the logo, Docs, search, the theme button, the
// language link and GitHub, and at 402 px the logo, Docs and search, beside
// the menu button. The home pages have the logo, Docs but on a phone, the
// language link and the button that hands over an ask, and no menu.
const HEADER_PAGES = ['/', '/guides/install/', '/ja/', '/ja/guides/install/'];
function headerFit(cfg) {
  const fails = [];
  const isHome = !!document.querySelector('.home'), header = document.querySelector(isHome ? '.home-header' : 'header.header');
  const border = header.getBoundingClientRect();
  const hs = getComputedStyle(header);
  const hb = { left: border.left + parseFloat(hs.paddingLeft), right: border.right - parseFloat(hs.paddingRight) };
  const shown = (el) => { const b = el.getBoundingClientRect(); return b.width > 0 && b.height > 0 && getComputedStyle(el).visibility !== 'hidden'; };
  // site-search has no box of its own (display: contents)
  const row = isHome ? header : document.querySelector('.site-header');
  const items = [...row.children].filter(shown);
  const want = isHome ? ['.site-title', ...(cfg.phone ? [] : ['.docs-link']), '.language-link', '.pill'] : ['.site-title', '.docs-link', '.site-search', ...(cfg.phone ? [] : ['ngx-theme-toggle', '.language-link', '.github-link'])];
  if (items.length !== want.length || items.some((el, i) => !el.matches(want[i]))) fails.push(`the header holds ${items.map((el) => el.className || el.tagName.toLowerCase()).join(', ')} at ${cfg.width} px, expected ${want.join(', ')}`);
  const menuButton = document.querySelector('button.site-menu-button'), hasMenu = !isHome && cfg.phone;
  if (Boolean(menuButton && shown(menuButton)) !== hasMenu) fails.push(`the menu button is ${hasMenu ? 'missing' : 'shown'} at ${cfg.width} px`);
  else if (hasMenu && menuButton.getBoundingClientRect().left < items.at(-1).getBoundingClientRect().right - 0.5) fails.push('the menu button covers the last item of the header');
  for (const el of items) {
    const b = el.getBoundingClientRect();
    const label = (el.textContent || el.getAttribute('aria-label') || el.className).trim().replace(/\s+/g, ' ').slice(0, 24);
    if (b.left < hb.left - 0.5 || b.right > hb.right + 0.5) fails.push(`"${label}" reaches outside the header's content box (${b.left.toFixed(1)} to ${b.right.toFixed(1)} of ${hb.left.toFixed(1)} to ${hb.right.toFixed(1)})`);
    const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      if (!n.data.trim() || !shown(n.parentElement)) continue;
      const range = document.createRange();
      range.selectNodeContents(n);
      const tops = [];
      for (const r of range.getClientRects()) if (r.width > 0 && !tops.some((t) => Math.abs(t - r.top) < r.height / 2)) tops.push(r.top);
      if (tops.length > 1) fails.push(`"${n.data.trim().slice(0, 24)}" takes ${tops.length} lines`);
    }
  }
  const top = items.filter((el) => el.parentElement === row);
  for (let i = 1; i < top.length; i++) {
    const a = top[i - 1].getBoundingClientRect(), b = top[i].getBoundingClientRect();
    if (b.left < a.right - 0.5) fails.push(`items ${i - 1} and ${i} of the header overlap`);
  }
  if (document.documentElement.scrollWidth > innerWidth + 1) fails.push('the page scrolls sideways');
  return fails;
}

async function main() {
  const opt = args();
  if (opt.jaFace === 'hiragino' && process.platform !== 'darwin') throw new Error('--ja-face hiragino requires the macOS system font');
  if (!fs.existsSync(path.join(opt.dist, 'index.html'))) throw new Error(`${opt.dist} has no index.html: run npm run build first`);
  const server = await serve(opt.dist);
  const failures = [];
  let loads = 0;
  let menus = 0;
  let sheets = 0;
  let searches = 0;
  let diagramLoads = 0;
  let headerLoads = 0;
  const notes = [];
  const headings = [];
  const transitions = ['color', 'background-color', 'border-color', 'border-top-color', 'border-right-color', 'border-bottom-color', 'border-left-color', 'outline-color', 'text-decoration-color', 'opacity', 'transform'];
  for (const engineName of opt.engines) {
    const engine = { chromium, webkit }[engineName];
    const browser = await engine.launch();
    const faceOf = (file, token) => fs.readFileSync(path.join(SITE, file), 'utf8').match(new RegExp(`${token}:\\s*"([^"]+)"`))[1];
    const monoFace = faceOf('src/styles/tokens.css', '--font-mono-face');
    for (const page of opt.pages) {
      for (const theme of ['light', 'dark']) {
        // One palette for every page, and one more for the home pages, in
        // both themes (site/DESIGN.md, "Color and typography")
        const isHome = ['/', '/ja/'].includes(page);
        const colors = themeColors(isHome ? 'home' : theme);
        const tokens = Object.values(colors);
        // Only current-theme shared syntax text may use the documentation palette.
        const syntax = Object.entries(colors).filter(([k]) => k.startsWith('--color-code-') || k === '--color-text-primary' || k === '--color-text-muted').map(([, v]) => v);
        for (const size of patternsFor(engineName)) {
          for (const reduced of [false, true]) {
            // Under reduced motion a home page has another form, which is measured in both patterns.
            if (reduced && size.width !== PC.width && !isHome) continue;
            const context = await browser.newContext({ viewport: size, colorScheme: theme, reducedMotion: reduced ? 'reduce' : 'no-preference' });
            const tab = await context.newPage();
            if (isHome) await allowFilm(tab);
            await tab.goto(server.url + page, { waitUntil: 'load' });
            if (opt.jaFace) await tab.addStyleTag({ content: `:root { --font-ja-faces: ${JA_FACES[opt.jaFace]} !important; }` });
            await tab.evaluate(() => document.fonts.ready);
            loads++;
            const tag = `${page} ${engineName} ${theme} ${size.width}x${size.height}${reduced ? ' reduced-motion' : ''}`;
            // The lights of the home pages go on by their own rules, which
            // check-home-interaction.mjs checks.
            if (isHome) {
              await lightsAreOn(tab);
              if (await isFilm(tab) === reduced) failures.push(`${tag}: the page is ${reduced ? 'the film' : 'its parts below each other'}`);
            }
            const running = await tab.evaluate((painted) => document.getAnimations().filter((a) => a.playState === 'running' && !a.effect?.target?.closest?.(painted)).length, PAINTED);
            if (running) failures.push(`${tag}: ${running} animation(s) running after the load`);
            const lang = await tab.evaluate(() => document.documentElement.lang);
            const cfg = {
              scale: SCALE,
              root: ROOT,
              tokens,
              syntax,
              spans: [...allowedSpanColors()],
              theme,
              spaces: SPACES,
              gutterNarrow: GUTTER_NARROW,
              radii: RADII,
              width: size.width,
              phone: size.width === PHONE.width,
              pc: size.width === PC.width,
              reduced,
              transitions,
              mono: monoFace,
              painted: PAINTED,
              letters: LETTERS,
              unlit: UNLIT,
              moves: MOVES,
              smallHome: SMALL_HOME,
              counts: {},
              lastLineStrict: LAST_LINE_STRICT.has(page),
              layoutOffsets: [
                ['.main-frame', 'padding-top'],
                ['.main-frame', 'padding-left'],
                ['.main-frame', 'padding-right'],
                ['.right-sidebar', 'padding-top'],
                ['.site-header', 'padding-right'],
              ],
            };
            const result = await tab.evaluate(inspect, cfg);
            for (const f of result.fails) (f.startsWith('note: ') ? notes : failures).push(`${tag}: ${f.slice(f.startsWith('note: ') ? 6 : 0)}`);
            if (result.counts.diagrams) diagramLoads++;
            if (result.counts.homeHeading) headings.push(`${tag.split(' ').slice(0, 2).join(' ')} ${size.width}: ${result.counts.homeHeading}`);
            const look = async (what) => {
              for (const f of await tab.evaluate(shadowsOnly, PAINTED)) failures.push(`${tag} ${what} open: ${f}`);
              for (const f of (await tab.evaluate(inspect, { ...cfg, width: 0, phone: false, pc: false })).fails.filter((x) => !x.startsWith('note: '))) if (!/scrolls sideways/.test(f)) failures.push(`${tag} ${what} open: ${f}`);
            };
            if (isHome) {
              await tab.evaluate(() => { navigator.clipboard.writeText = () => Promise.resolve(); });
              for (const [what, press, sheet] of [['ticket', '.home-header .pill', '.ticket'], ['card', '.ticket [data-read]', '.card']]) {
                await tab.evaluate((q) => document.querySelector(q).click(), press);
                await tab.waitForFunction((q) => document.querySelector(`${q}:popover-open`), sheet);
                await look(what);
                sheets++;
              }
            }
            if (!reduced) {
              // The search dialog open, and the menu of a page that has its button
              const search = tab.locator('button[data-open-modal]');
              if (await search.isVisible()) {
                try {
                  await search.click({ timeout: 5000 });
                } catch {
                  failures.push(`${tag}: the search button cannot be clicked (another element covers it)`);
                  await context.close();
                  continue;
                }
                // Pagefind shows each result first as a placeholder, while
                // the result's fragment loads, and then as the result. The
                // fragments are held until the placeholders have been
                // checked, so that both states are checked on every run,
                // whatever the timing of the requests.
                let release;
                let heldRequests = 0;
                const held = new Promise((resolve) => (release = resolve));
                await tab.route('**/pagefind/fragment/**', async (route) => {
                  heldRequests++;
                  await held;
                  await route.continue();
                });
                await tab.locator('dialog[open] input').fill('filter');
                await tab.locator('#site__search .pagefind-ui__search-clear').waitFor({ state: 'visible' });
                const searchControls = await tab.evaluate(() => {
                  const input = document.querySelector('dialog[open] input');
                  const cancel = document.querySelector('dialog[open] button[data-close-modal]');
                  if (!input || !cancel || !cancel.getBoundingClientRect().width) return null;
                  return { inputRight: input.getBoundingClientRect().right, cancelLeft: cancel.getBoundingClientRect().left };
                });
                if (searchControls && searchControls.inputRight + 8 > searchControls.cancelLeft) {
                  failures.push(`${tag} search open: input and cancel button need an 8 px gap`);
                }
                const clearInsideInput = await tab.evaluate(() => {
                  const input = document.querySelector('dialog[open] input').getBoundingClientRect();
                  const clear = document.querySelector('#site__search .pagefind-ui__search-clear').getBoundingClientRect();
                  return clear.left >= input.left - 1 && clear.right <= input.right + 1;
                });
                if (!clearInsideInput) failures.push(`${tag} search open: clear button extends outside the input`);
                const states = [];
                const placeholders = tab.locator('#site__search .pagefind-ui__loading');
                // Only a timeout means that a state did not come; any other
                // error is a fault of this check and stops it.
                const timedOut = (e) => {
                  if (e?.name !== 'TimeoutError') throw e;
                };
                try {
                  await placeholders.first().waitFor({ timeout: 10000 });
                  for (const f of await tab.evaluate(shadowsOnly, PAINTED)) failures.push(`${tag} search open, loading: ${f}`);
                  for (const f of (await tab.evaluate(inspect, { ...cfg, width: 0, phone: false, pc: false })).fails.filter((x) => !x.startsWith('note: '))) if (!/scrolls sideways/.test(f)) failures.push(`${tag} search open, loading: ${f}`);
                  // The loading state was checked only if the fragments were
                  // held and the placeholders were still there afterwards.
                  const left = await placeholders.count();
                  if (heldRequests === 0) failures.push(`${tag}: no request for the fragments of the search results was held, so the placeholders may not have been checked`);
                  else if (left === 0) failures.push(`${tag}: the placeholders of the search results were gone after the check, although ${heldRequests} request(s) for their fragments were held`);
                  else states.push('loading');
                } catch (e) {
                  timedOut(e);
                  failures.push(`${tag}: the search for "filter" showed no result placeholder within 10 s`);
                }
                release();
                try {
                  await tab.waitForFunction(() => !document.querySelector('#site__search .pagefind-ui__loading') && document.querySelector('#site__search .pagefind-ui__result-link'), null, { timeout: 10000 });
                  states.push('settled');
                  // A modal can clip its children without widening the body.
                  // Check actual result rows, including the nested excerpts.
                  const clippedResults = await tab.evaluate(() => {
                    const area = document.querySelector('#site__search .pagefind-ui__results-area');
                    const bounds = area.getBoundingClientRect();
                    return [...area.querySelectorAll('.pagefind-ui__result-title, .pagefind-ui__result-excerpt')]
                      .filter((el) => {
                        const rect = el.getBoundingClientRect();
                        return rect.width && (rect.left < bounds.left - 1 || rect.right > bounds.right + 1 || el.scrollWidth > el.clientWidth + 1);
                      })
                      .map((el) => `${el.classList[0]}: ${el.textContent.trim().slice(0, 80)}`);
                  });
                  for (const row of clippedResults) failures.push(`${tag} search open: result extends outside the search panel: ${row}`);
                  for (const f of await tab.evaluate(shadowsOnly, PAINTED)) failures.push(`${tag} search open: ${f}`);
                  for (const f of (await tab.evaluate(inspect, { ...cfg, width: 0, phone: false, pc: false })).fails.filter((x) => !x.startsWith('note: '))) if (!/scrolls sideways/.test(f)) failures.push(`${tag} search open: ${f}`);
                } catch (e) {
                  timedOut(e);
                  failures.push(`${tag}: the results of the search for "filter" did not finish loading within 10 s`);
                }
                await tab.unroute('**/pagefind/fragment/**');
                if (states.length === 2) searches++;
                await tab.keyboard.press('Escape');
              }
              const menu = tab.locator('button.site-menu-button');
              if (await menu.isVisible()) {
                try {
                  await menu.click({ timeout: 5000 });
                } catch {
                  failures.push(`${tag}: the menu button cannot be clicked`);
                }
                await tab.waitForTimeout(100);
                if (!(await tab.locator('#site__sidebar:popover-open').count())) failures.push(`${tag}: the menu did not open`);
                menus++;
                await look('menu');
              }
            }
            await context.close();
          }
        }
        // site/DESIGN.md, "Color and typography": without JavaScript the OS
        // setting chooses the theme, and the home pages keep their palette
        const context = await browser.newContext({ viewport: patternsFor(engineName)[0], colorScheme: theme, javaScriptEnabled: false });
        const tab = await context.newPage();
        await tab.goto(server.url + page, { waitUntil: 'load' });
        const bg = await tab.evaluate(() => getComputedStyle(document.body).backgroundColor);
        const want = colors['--color-bg-primary'];
        const got = '#' + bg.match(/\d+/g).slice(0, 3).map((x) => Number(x).toString(16).padStart(2, '0')).join('');
        if (got !== want) failures.push(`${page} ${engineName} ${theme} without JavaScript: the page background is ${got}, not bg ${want}`);
        await context.close();
        loads++;
      }
    }
    // site/DESIGN.md, "Components and interactions": the header, in light
    for (const { width, height } of patternsFor(engineName)) {
      for (const page of HEADER_PAGES) {
        const context = await browser.newContext({ viewport: { width, height } });
        const tab = await context.newPage();
        await tab.goto(server.url + page, { waitUntil: 'load' });
        if (opt.jaFace) await tab.addStyleTag({ content: `:root { --font-ja-faces: ${JA_FACES[opt.jaFace]} !important; }` });
        await tab.evaluate(() => document.fonts.ready);
        loads++;
        headerLoads++;
        for (const f of await tab.evaluate(headerFit, { width, phone: width === PHONE.width })) failures.push(`${page} ${engineName} light ${width}x${height} header: ${f}`);
        await context.close();
      }
    }
    await browser.close();
  }
  await server.close();
  // One note per page and element, whatever the engine, theme or size
  const distinctNotes = [...new Set(notes.map((n) => n.replace(/^(\S+) \S+ \S+ \S+( reduced-motion)?: /, '$1: ')))];
  for (const n of distinctNotes) console.log(`note: ${n}`);
  if (distinctNotes.length) console.log(`check-styles: ${distinctNotes.length} note(s): last lines of one or two characters on pages of docs/ outside PAGES`);
  // One line per distinct failure; the same element fails on many pages.
  const counted = new Map();
  for (const f of failures) {
    const key = f.replace(/^\S+ \S+ \S+ \S+( reduced-motion)?( search open(, loading)?| (menu|ticket|card) open)?: /, '');
    const e = counted.get(key) ?? { n: 0, first: f };
    e.n++;
    counted.set(key, e);
  }
  for (const { n, first } of counted.values()) console.log(`${first}${n > 1 ? ` (and ${n - 1} more page, engine, theme or size)` : ''}`);
  if (failures.length) {
    console.log(`check-styles: ${failures.length} failure(s), ${counted.size} distinct; ${loads} page loads of ${opt.pages.length} pages in ${opt.engines.join(' and ')}`);
    process.exit(1);
  }
  console.log(`check-styles: home page heading lines: ${headings.join(', ')}`);
  if (headerLoads) console.log(`check-styles: the items of the header on one line at ${opt.engines.flatMap(patternsFor).map((s) => s.width).join(' and ')} px: ${HEADER_PAGES.join(', ')}`);
  console.log(`check-styles: ok; ${diagramLoads} page loads with a diagram; ${loads} page loads of ${opt.pages.length} pages in ${opt.engines.join(' and ')}, light and dark, ${opt.engines.flatMap(patternsFor).map((s) => `${s.width}x${s.height}`).join(' and ')}; ${searches} with the search dialog open (results loading and loaded), ${menus} with the menu open, ${sheets} with a ticket or a card of a home page open`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});

// The checks ("The site" in AGENTS.md) on the built CSS
// and HTML, and on the CSS of site/src/:
//
// - no hex color in the built CSS outside the declarations of tokens.css
//   and Expressive Code's stylesheet (_astro/ec.*.css) (site/DESIGN.md, "Color and typography"); a hex with
//   alpha 0 is the minified `transparent`;
// - no hex color in site/src/ outside src/styles/tokens.css (site/DESIGN.md, "Color and typography");
// - no gradient, as a color or as a mask, and no SVG gradient on any page
//   (site/DESIGN.md, "Color and typography");
// - no text-wrap: pretty or balance (site/DESIGN.md, "Color and typography");
// - word-break: keep-all or auto-phrase only for the h2 of Japanese pages,
//   the labels of diagrams and the texts that a page hands to an agent
//   (site/DESIGN.md, "Color and typography");
// - no word-break: break-all, which breaks a name between any two letters
//   (CSS Text 3, 5.1): a Latin name inside Japanese text is a word
//   (site/DESIGN.md, "Code, identifiers and lists that read the same on a phone");
// - transitions only of color, background color, border color, opacity
//   and transform, for 200 ms or less, no transition-property: all, and no
//   animation of top, left, width or height (site/DESIGN.md, "Components and interactions");
// - the one exception, the painted layers of the home pages (site/DESIGN.md,
//   "The pictures of the home page"), whose rules name [data-paint] in every
//   selector: gradients and masks, one picture that takes the place of
//   another within 750 ms, and the light after the load, whose layers are
//   animations of transform and opacity that run once and end within 2.5
//   seconds, on screens without reduced motion. The mask that brings another
//   paint may move too.
//   check-home.mjs checks that such a layer holds no word and no control, and
//   check-home-interaction.mjs the light in the browsers;
// - what a light does to words, by name: it shows the large lines of the film,
//   whose letters have a mask that follows the scroll position;
// - and what moves on the home pages when a reader presses something, by name
//   (MOVES; site/DESIGN.md, "The asks of the home page"): a card comes and
//   goes, and what has been handed over goes into the ruby. Each has a longest
//   time, moves by transform and opacity alone, and not at all under reduced
//   motion;
// - the order of the cascade in every page: the order of the layers stands
//   before the first stylesheet and names every layer (src/own/Head.astro),
//   and all pages of a version start with the same stylesheet, that of
//   src/own/styles.mjs, so that a route cannot change the look of another;
// - the palette of data-home on the pages that have data-home on their html
//   element, and on no other page (scripts/lib/postcss-home-tokens.mjs);
// - no element with the class is-terminal on any page (site/DESIGN.md, "Components and interactions");
// - no external font URL in the built CSS or HTML (site/DESIGN.md, "Color and typography").
//
//   node scripts/check-css.mjs [--dist DIR]
import fs from 'node:fs';
import path from 'node:path';
import postcss from 'postcss';
import { TOKENS_CSS, SITE_ROOT } from './lib/tokens.mjs';

function args() {
  const a = process.argv.slice(2);
  const out = { dist: path.join(SITE_ROOT, 'dist') };
  for (let i = 0; i < a.length; i++) {
    if (a[i] === '--dist') out.dist = path.resolve(a[++i]);
    else throw new Error(`unknown argument ${a[i]}`);
  }
  return out;
}

const HEX = /#[0-9a-fA-F]{3,8}\b/g;
const normal = (h) => {
  h = h.toLowerCase().slice(1);
  if (h.length === 3 || h.length === 4) h = [...h].map((c) => c + c).join('');
  return '#' + h;
};
const transparent = (h) => {
  const n = normal(h);
  return n.length === 9 && n.endsWith('00');
};
// site/DESIGN.md, "Components and interactions": the properties that may move, as computed names
const MOVING = new Set(['color', 'background-color', 'border-color', 'border-top-color', 'border-right-color', 'border-bottom-color', 'border-left-color', 'outline-color', 'text-decoration-color', 'opacity', 'transform']);
// Declarations of third-party generated stylesheets that this check
// lets pass, each with the reason. Nothing that a checked page renders.
const EXEMPT = [
  {
    selector: /^\.expressive-code \.copy button$/,
    prop: /^transition-property$/,
    reason: 'Expressive Code\'s copy button, whose stylesheet does not go through the build\'s PostCSS; site.css sets opacity, background-color and border-color, and check-styles.mjs checks the computed value',
  },
];

// The painted layers of the home pages (src/home-page/home.css): every
// selector of a rule names the mark, so that this check needs no browser.
const selectorsOf = (d) => (d.parent.type === 'rule' ? d.parent.selector : '').split(/,(?![^(]*\))/).map((selector) => selector.trim());
const isPainted = (d) => selectorsOf(d).every((selector) => /\[data-paint\]/.test(selector));
const LIGHTS = /^light-/, LIGHTS_END = 2500, DISSOLVE = 750;
// A mask that moves is painted again for every frame, so only the layer that brings another paint has one.
const LIGHTS_MOVE = new Set(['transform', 'opacity']), MASK_MOVES = 'light-passes';
// The letters of the title and of the other large lines, which a light shows with a mask
const LETTERS = /\s(h1|:is\(h1, ?h2, ?\.large\)) \.phrase$/;
const isLetterMask = (d) => /^(-webkit-)?mask(-image)?$/.test(d.prop) && selectorsOf(d).every((selector) => LETTERS.test(selector));
/**
 * What moves when a reader presses something (src/home-page/home.css and
 * ask.css), and for how many milliseconds at most. A sheet that also moves when
 * it closes stays there and on top until then.
 */
const MOVES = { '.card': 360, '.paper': 360, '.says': 420, '.topics': 420 };
const STAYS = /^(display|overlay) [\d.]+m?s allow-discrete$/;
/** The selectors of a declaration, with those in an :is() that is the whole selector */
const eachOf = (d) => selectorsOf(d).flatMap((selector) => /^:is\((.*)\)$/.exec(selector)?.[1].split(',').map((one) => one.trim()) ?? [selector]);
// The @media conditions around a node, joined
function mediaOf(node) {
  const found = [];
  for (let p = node.parent; p; p = p.parent) if (p.type === 'atrule' && p.name === 'media') found.push(p.params);
  return found.join(' and ').replace(/\s+/g, ' ');
}

function walk(dir, ext, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, ext, out);
    else if (ext.test(e.name)) out.push(p);
  }
  return out;
}

function times(value) {
  return [...value.matchAll(/(?<![\w-])(-?[0-9.]+)(ms|s)\b/g)].map((m) => parseFloat(m[1]) * (m[2] === 's' ? 1000 : 1));
}

function main() {
  const opt = args();
  const problems = [];
  const exempted = new Map();
  const tokenRoot = postcss.parse(fs.readFileSync(TOKENS_CSS, 'utf8'));
  const tokenDecls = new Set();
  tokenRoot.walkDecls((d) => {
    for (const m of d.value.matchAll(HEX)) tokenDecls.add(`${d.prop}:${normal(m[0])}`);
  });

  // The built CSS: the files under _astro/ and the <style> elements of the pages
  const sheets = walk(path.join(opt.dist, '_astro'), /\.css$/).map((f) => ({ name: path.relative(opt.dist, f), css: fs.readFileSync(f, 'utf8') }));
  const pages = walk(opt.dist, /\.html$/);
  const inline = new Map();
  const layerOrders = new Map();
  const firstSheets = new Map();
  // Whether a stylesheet has the palette of data-home, by its address. A
  // stylesheet that is not in the build is a problem of check-built-links.mjs
  // or of the hosts below.
  const homePalette = new Map();
  const hasHomePalette = (href) => {
    const file = path.join(opt.dist, href);
    if (!homePalette.has(href)) homePalette.set(href, fs.existsSync(file) && fs.readFileSync(file, 'utf8').includes('[data-home]'));
    return homePalette.get(href);
  };
  for (const p of pages) {
    const html = fs.readFileSync(p, 'utf8');
    // The home pages have the text of their stylesheets, with the names of the files (settle-home.mjs).
    const links = [...html.matchAll(/<link\b[^>]*\brel="stylesheet"[^>]*>|<style data-from="[^"]*">/g)], addressOf = (tag) => /\b(?:href|data-from)="([^"]*)"/.exec(tag)?.[1];
    if (links.length) {
      const file = path.relative(opt.dist, p);
      const order = /<style>\s*@layer ([^;{}]+);\s*<\/style>/.exec(html);
      if (!order || order.index > links[0].index) problems.push(`${file}: no order of the cascade layers before the first stylesheet (src/own/Head.astro)`);
      else if (!layerOrders.has(order[1])) layerOrders.set(order[1], file);
      const version = file.startsWith(`v2${path.sep}`) ? 'v2' : 'v3';
      const first = addressOf(links.find(([tag]) => !/\bmedia="print"/.test(tag))?.[0] ?? '');
      if (!firstSheets.has(version)) firstSheets.set(version, new Map());
      if (!firstSheets.get(version).has(first)) firstSheets.get(version).set(first, file);
      const wants = /<html\b[^>]*\sdata-home\b/.test(html);
      const has = links.some(([tag]) => hasHomePalette(addressOf(tag))) || /<style\b[^>]*>[^<]*\[data-home\]/.test(html);
      if (wants !== has) problems.push(`${file}: ${wants ? 'data-home without its palette: import src/styles/tokens.css?home in the document of the page' : 'the palette of data-home on a page without data-home'}`);
    }
    for (const [tag, css] of html.matchAll(/<style[^>]*>([\s\S]*?)<\/style>/g)) {
      const from = /^<style data-from="([^"]*)">/.exec(tag)?.[1];
      if (!from) {
        if (!inline.has(css)) inline.set(css, path.relative(opt.dist, p));
      } else if (sheets.find(({ name }) => `/${name}` === from)?.css.trim() !== css) problems.push(`${path.relative(opt.dist, p)}: the styles of ${from} in the page are not those of the file`);
    }
    if (/class="[^"]*\bis-terminal\b/.test(html)) problems.push(`${path.relative(opt.dist, p)}: an element with the class is-terminal (a terminal frame; site/DESIGN.md, "Components and interactions")`);
    for (const m of html.matchAll(/<link\b[^>]*>/g)) {
      const tag = m[0];
      if (/rel="(stylesheet|preload|preconnect|dns-prefetch)"/.test(tag) && /href="(https?:)?\/\//.test(tag)) problems.push(`${path.relative(opt.dist, p)}: a link to another host: ${tag}`);
    }
    if (/fonts\.(googleapis|gstatic)\.com|use\.typekit|fonts\.bunny/.test(html)) problems.push(`${path.relative(opt.dist, p)}: names a hosted font service`);
    for (const [tag] of html.matchAll(/<(linear|radial)Gradient\b[^>]*>/gi)) problems.push(`${path.relative(opt.dist, p)}: an SVG gradient: ${tag} (site/DESIGN.md, "Color and typography")`);
  }
  for (const [css, page] of inline) sheets.push({ name: `<style> of ${page}`, css });
  if (layerOrders.size > 1) problems.push(`the pages name different orders of the cascade layers: ${[...layerOrders].map(([order, file]) => `${order} (${file})`).join('; ')}`);
  for (const [version, first] of firstSheets) if (first.size > 1) problems.push(`the ${version} pages start with different stylesheets, so their rules have different places: ${[...first].map(([href, file]) => `${href} (${file})`).join(', ')}; import src/own/styles.mjs first in the document of each kind of page`);
  const layers = new Set([...layerOrders.keys()].flatMap((order) => order.split(',').map((name) => name.trim())));

  let lights = 0;
  const moves = new Map(Object.keys(MOVES).map((selector) => [selector, { moving: 0, still: 0 }]));
  for (const { name, css } of sheets) {
    const ec = /^_astro\/ec\.[^/]+\.css$/.test(name);
    const root = postcss.parse(css);
    root.walkAtRules('font-face', (r) => {
      r.walkDecls('src', (d) => {
        if (/url\(\s*["']?(https?:)?\/\//.test(d.value)) problems.push(`${name}: @font-face loads a font from another host: ${d.value.slice(0, 120)}`);
      });
    });
    root.walkAtRules('import', (r) => {
      if (/(https?:)?\/\//.test(r.params)) problems.push(`${name}: @import from another host: ${r.params}`);
    });
    root.walkAtRules('layer', (r) => {
      for (const layer of r.params.split(',').map((name) => name.trim())) if (!layers.has(layer)) problems.push(`${name}: @layer ${layer || '(without a name)'}, which the order of the layers does not name (src/own/Head.astro)`);
    });
    root.walkAtRules(/keyframes$/, (r) => {
      r.walkDecls((d) => {
        const isLight = LIGHTS.test(r.params), mayMove = LIGHTS_MOVE.has(d.prop) || (r.params === MASK_MOVES && /^(-webkit-)?mask-position$/.test(d.prop));
        if (isLight ? !mayMove : /^(top|left|width|height)$/.test(d.prop)) problems.push(`${name}: @keyframes ${r.params} animates ${d.prop} (site/DESIGN.md, "${isLight ? 'The pictures of the home page' : 'Components and interactions'}")`);
      });
    });
    root.walkDecls((d) => {
      const sel = d.parent.type === 'rule' ? d.parent.selector : `@${d.parent.name} ${d.parent.params ?? ''}`;
      const where = `${name}: ${sel.slice(0, 100)} { ${d.prop}: ${d.value.slice(0, 80)} }`;
      const ex = EXEMPT.find((e) => e.selector.test(sel) && e.prop.test(d.prop));
      const report = (msg) => {
        if (ex) exempted.set(`${sel.slice(0, 80)} ${d.prop}`, ex.reason);
        else problems.push(`${where}: ${msg}`);
      };
      if (!ec) {
        for (const m of d.value.matchAll(HEX)) {
          if (transparent(m[0])) continue;
          if (!tokenDecls.has(`${d.prop}:${normal(m[0])}`)) report(`hex color ${m[0]} outside tokens.css (site/DESIGN.md, "Color and typography")`);
        }
      }
      if (/^text-wrap(-style)?$/.test(d.prop) && /\b(pretty|balance)\b/.test(d.value)) report('text-wrap pretty or balance (site/DESIGN.md, "Color and typography")');
      if (d.prop === 'word-break' && /keep-all|auto-phrase/.test(d.value)) {
        const ok = sel.split(',').every((s) => /\[lang=["']?ja["']?\][^,]*\bh2\b/.test(s) || /\.diagram-(label|note)\b/.test(s) || /^\s*(\.action-text|\.ask-text|\.other-asks)(?![\w-])[^,\s]*:lang\(ja\)$/.test(s));
        if (!ok) report(`${d.value} outside the h2 of Japanese pages, diagram labels and the texts for an agent (site/DESIGN.md, "Color and typography")`);
      }
      if (d.prop === 'word-break' && /break-all/.test(d.value)) report('word-break: break-all, which breaks a name inside a word (site/DESIGN.md, "Code, identifiers and lists that read the same on a phone")');
      if (d.prop === 'transition' || d.prop === 'transition-property') {
        for (const item of d.value.split(/,(?![^(]*\))/)) {
          if (moves.has(sel) && STAYS.test(item.trim())) continue;
          const words = item.trim().split(/\s+/);
          const prop = d.prop === 'transition-property' ? words[0] : words.find((w) => !/^(-?[0-9.]+m?s|ease.*|linear|step.*|cubic-bezier\(.*|allow-discrete|normal)$/.test(w));
          if (!prop || /^(none|inherit|initial|unset|var\()/.test(prop)) continue;
          if (prop === 'all') report('transition of all (site/DESIGN.md, "Components and interactions")');
          else if (!MOVING.has(prop)) report(`transition of ${prop}, not one of color, background color, border color, opacity and transform (site/DESIGN.md, "Components and interactions")`);
        }
      }
      const isLight = isPainted(d) && /^animation(-name)?$/.test(d.prop) && /\blight-/.test(d.value);
      if (isLight) {
        // The time of an animation comes first and its delay second.
        lights++;
        const [length = 0, delay = 0] = times(d.value), media = mediaOf(d.parent);
        if (length + delay > LIGHTS_END) report(`${length + delay} ms, over the ${LIGHTS_END} of the light after the load (site/DESIGN.md, "The pictures of the home page")`);
        if (/\b(infinite|alternate(-reverse)?)\b/.test(d.value) || (d.prop === 'animation' && /(?<![\w.(-])(?!1\b)\d+(\.\d+)?(?![\w.%)])/.test(d.value.replace(/\([^)]*\)/g, '')))) report('a light that runs more than once (site/DESIGN.md, "The pictures of the home page")');
        if (!/\bscreen\b/.test(media) || !/prefers-reduced-motion: ?no-preference/.test(media)) report('not inside @media screen and (prefers-reduced-motion: no-preference) (site/DESIGN.md, "The pictures of the home page")');
      } else if (/^(transition|transition-duration|animation|animation-duration|transition-delay|animation-delay)$/.test(d.prop)) {
        // A painted layer may dissolve: its duration and its delay count together.
        const isDissolving = isPainted(d) && /^transition(-duration)?$/.test(d.prop), all = times(d.value);
        const named = d.prop === 'transition' ? eachOf(d).filter((selector) => moves.has(selector)) : [];
        const isStill = d.value === 'none' && /prefers-reduced-motion: ?reduce/.test(mediaOf(d.parent));
        for (const selector of named) moves.get(selector)[isStill ? 'still' : 'moving']++;
        const isNamed = named.length > 0 && named.length === eachOf(d).length;
        const longest = isDissolving ? all.reduce((sum, t) => sum + t, 0) : Math.max(0, ...all), most = isDissolving ? DISSOLVE : isNamed ? Math.min(...named.map((selector) => MOVES[selector])) : 200;
        if (longest > most) report(`${longest} ms, over ${most} ms (site/DESIGN.md, "Components and interactions")`);
      }
      if (/^(animation|scroll|view)-timeline/.test(d.prop) || (/^animation-(duration|delay|iteration-count)$/.test(d.prop) && isPainted(d))) report('an animation that follows the scroll position, or a light whose times are not in one `animation` (site/DESIGN.md, "The pictures of the home page")');
      if (/\bgradient\(/.test(d.value) && !ec && !isPainted(d) && !isLetterMask(d)) report('a gradient outside the painted layers of the home pages (site/DESIGN.md, "The pictures of the home page")');
    });
  }

  // A minifier once dropped declarations of a motion that it did not know.
  if (lights < 4) problems.push(`the built CSS has ${lights} layers that move with the light of the first screen of the home pages, not the 4 of src/home-page/home.css`);
  for (const [selector, { moving, still }] of moves) if (moving !== 1 || still !== 1) problems.push(`${selector} needs one transition, and none under prefers-reduced-motion: reduce (site/DESIGN.md, "The asks of the home page"); the built CSS has ${moving} and ${still}`);

  // Component CSS: no hex outside tokens.css (site/DESIGN.md, "Color and typography")
  for (const f of walk(path.join(SITE_ROOT, 'src'), /\.(css|astro|mjs|js|ts|mdx)$/)) {
    if (path.resolve(f) === path.resolve(TOKENS_CSS)) continue;
    const text = fs.readFileSync(f, 'utf8');
    for (const m of text.matchAll(/(?<![&\w])#[0-9a-fA-F]{3}(?:[0-9a-fA-F]{3})?(?:[0-9a-fA-F]{2})?\b(?![-\w])/g)) {
      const line = text.slice(0, m.index).split('\n').length;
      const lineText = text.split('\n')[line - 1];
      // ids in links and selectors (href="#x", .a#b) are not colors
      if (/href=|id=|slug:|#_top|#[a-z]/i.test(m[0].slice(1)) && !/^#[0-9a-f]+$/i.test(m[0])) continue;
      if (/(color|background|border|fill|stroke|outline|shadow|:\s*#)/i.test(lineText)) problems.push(`${path.relative(SITE_ROOT, f)}:${line}: hex color ${m[0]} outside tokens.css (site/DESIGN.md, "Color and typography")`);
    }
  }

  // A color that nobody has named is that of the text around it, and nothing says so. `var(--name, other)` does not name it.
  const named = new Set(), files = walk(path.join(SITE_ROOT, 'src'), /\.(css|astro|mjs|js|mdx)$/).map((f) => [f, fs.readFileSync(f, 'utf8')]);
  for (const text of [...files.map(([, text]) => text), ...sheets.map(({ css }) => css)]) {
    for (const [, name] of text.matchAll(/(?<![\w-]|var\(\s*)(--[\w-]+)['"]?\s*[:,](?!:)/g)) named.add(name);
    for (const [, names] of text.matchAll(/define:vars=\{\{([^}]*)\}\}/g)) for (const [, name] of names.matchAll(/['"]?([\w-]+)['"]?\s*(?=[:,}]|$)/g)) named.add(`--${name}`);
  }
  for (const [f, text] of files) for (const { 1: name, index } of text.matchAll(/var\((--[\w-]+)\)/g)) {
    if (!named.has(name)) problems.push(`${path.relative(SITE_ROOT, f)}:${text.slice(0, index).split('\n').length}: var(${name}), which nothing names`);
  }

  for (const [what, why] of exempted) console.log(`exempt: ${what}: ${why}`);
  for (const p of problems) console.log(p);
  if (problems.length) {
    console.log(`check-css: ${problems.length} problem(s); ${sheets.length} stylesheets and ${pages.length} pages checked`);
    process.exit(1);
  }
  console.log(`check-css: ok; ${sheets.length} stylesheets and ${pages.length} pages checked, ${exempted.size} declaration(s) exempt, ${lights} layers of the first screen of the home pages move with its light`);
}

main();

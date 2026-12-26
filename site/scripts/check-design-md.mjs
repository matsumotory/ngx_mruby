// site/DESIGN.md is the single source of the design rules of the site, and
// src/styles/tokens.css holds the values that the pages use. This check
// fails when the two differ:
//
// - colors: every color of the light, dark and home groups of the front
//   matter is the --color-<name> of the light block (:root), of the forced
//   dark block (:root[data-theme="dark"][data-theme-script]) and of the
//   block of a page with data-home (:root[data-home][data-theme]) of
//   tokens.css, and every --color-* of those blocks is in the front matter;
// - rounded: none, frame, control and pill are --radius-code,
//   --radius-frame, --radius-control and --radius-pill;
// - spacing: space-1 to space-9, gutter, gutter-narrow (the --gutter of
//   the media query at 640 px), measure, content-width-home, header-height;
// - typography: the size, line height, weight and family of h1, h2, h3,
//   body, nav and caption in English (:root) and Japanese
//   (:root[lang="ja"]), and of code (the family is the first of the stack
//   of --font-latin, --font-ja-faces or --font-mono-face, without
//   " Variable"; h1 and h2 take --weight-heading, h3 --weight-h3, the rest
//   400);
// - typography.home: the sizes of the words of the home pages are those that
//   src/home-page/home.css gives them in a window of 1440 px, and their
//   weight is --weight-home of the block of a page with data-home;
// - motion: state-change is --duration-short, first-act the time until the
//   last light of src/home-page/home.css is at its end, and rev and repaint
//   the times of src/home-page/engine/director.js;
// - pictures.paint: the two colors of each sample of paint are those of
//   src/home-page/engine/paint.js.
//
//   node scripts/check-design-md.mjs [--design FILE] [--tokens FILE]
//
// It reads the front matter with a small parser for the subset that
// DESIGN.md uses (nested maps of scalars, and a folded string), so that it
// needs no YAML package. It exits 1 and lists every difference.
import fs from 'node:fs';
import path from 'node:path';
import postcss from 'postcss';
import { CALM, REPAINT } from '../src/home-page/engine/director.js';
import { SAMPLES } from '../src/home-page/engine/paint.js';

const SITE = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const args = process.argv.slice(2);
let designFile = path.join(SITE, 'DESIGN.md');
let tokensFile = path.join(SITE, 'src/styles/tokens.css');
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--design') designFile = path.resolve(args[++i]);
  else if (args[i] === '--tokens') tokensFile = path.resolve(args[++i]);
  else throw new Error(`unknown argument ${args[i]}`);
}

/** The front matter of a DESIGN.md as nested objects of strings. */
export function frontMatter(text) {
  const m = /^---\n([\s\S]*?)\n---\n/.exec(text);
  if (!m) throw new Error('DESIGN.md: no YAML front matter between two lines of ---');
  const lines = m[1].split('\n');
  const root = {};
  const stack = [{ indent: -1, obj: root }];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line.trim() || line.trim().startsWith('#')) continue;
    const indent = line.length - line.trimStart().length;
    const kv = /^([A-Za-z0-9_-]+):(?:\s+(.*))?$/.exec(line.trim());
    if (!kv) throw new Error(`DESIGN.md front matter, line ${i + 2}: not "key: value": ${line}`);
    while (stack.at(-1).indent >= indent) stack.pop();
    const parent = stack.at(-1).obj;
    const [, key, raw = ''] = kv;
    if (key in parent) throw new Error(`DESIGN.md front matter, line ${i + 2}: ${key} defined twice`);
    if (raw === '' ) {
      parent[key] = {};
      stack.push({ indent, obj: parent[key] });
    } else if (/^[>|]-?$/.test(raw)) {
      const parts = [];
      while (i + 1 < lines.length && (lines[i + 1].trim() === '' || lines[i + 1].length - lines[i + 1].trimStart().length > indent)) parts.push(lines[++i].trim());
      parent[key] = parts.join(' ').trim();
    } else {
      parent[key] = raw.replace(/^"(.*)"$/, '$1').replace(/^'(.*)'$/, '$1');
    }
  }
  return root;
}

/** The custom properties of tokens.css by block: selector, and @media or not. */
function tokenBlocks(file) {
  const out = new Map();
  postcss.parse(fs.readFileSync(file, 'utf8')).walkRules((rule) => {
    const media = rule.parent?.type === 'atrule' && rule.parent.name === 'media' ? rule.parent.params.replace(/\s+/g, ' ') : '';
    if (rule.parent?.type === 'atrule' && rule.parent.name !== 'media') return;
    const key = `${media}|${rule.selector}`;
    const decls = out.get(key) ?? {};
    rule.walkDecls(/^--/, (d) => { decls[d.prop] = d.value.trim(); });
    out.set(key, decls);
  });
  return out;
}

const problems = [];
const design = frontMatter(fs.readFileSync(designFile, 'utf8'));
const blocks = tokenBlocks(tokensFile);
const block = (selector, media = '') => blocks.get(`${media}|${selector}`) ?? {};
const root = block(':root');
const DARK = ':root[data-theme="dark"][data-theme-script]';
const HOME = ':root[data-home][data-theme]';
const ja = block(':root[lang="ja"]');
const narrow = block(':root', '(max-width: 640px)');
const resolve = (decls, value) => {
  for (let n = 0; n < 5 && /^var\(/.test(value ?? ''); n++) value = decls[/^var\((--[a-z0-9-]+)\)$/.exec(value)?.[1]] ?? root[/^var\((--[a-z0-9-]+)\)$/.exec(value)?.[1]];
  return value;
};
const norm = (v) => String(v ?? '').trim().toLowerCase().replace(/^0(px|rem|em|ms)?$/, '0').replace(/^0\.(\d)/, '.$1');
const same = (what, want, got) => {
  if (norm(want) !== norm(got)) problems.push(`${what}: DESIGN.md says ${want ?? '(nothing)'}, tokens.css has ${got ?? '(nothing)'}`);
};
let compared = 0;

// Colors
for (const [theme, selector] of [['light', ':root'], ['dark', DARK], ['home', HOME]]) {
  const yaml = design.colors?.[theme] ?? {};
  const css = Object.fromEntries(Object.entries(block(selector)).filter(([k]) => k.startsWith('--color-')));
  for (const [name, value] of Object.entries(yaml)) { compared++; same(`colors.${theme}.${name}`, value, css[`--color-${name}`]); }
  for (const prop of Object.keys(css)) if (!(prop.slice('--color-'.length) in yaml)) problems.push(`colors.${theme}: tokens.css has ${prop} ${css[prop]}, DESIGN.md does not`);
}
const primary = /^\{colors\.(\w+)\.([\w-]+)\}$/.exec(design.colors?.primary ?? '');
if (!primary || !design.colors?.[primary[1]]?.[primary[2]]) problems.push(`colors.primary: ${design.colors?.primary ?? '(nothing)'} is not a reference to a color of the light or dark group`);

// Radii
for (const [name, prop] of [['none', '--radius-code'], ['frame', '--radius-frame'], ['control', '--radius-control'], ['pill', '--radius-pill']]) {
  compared++;
  same(`rounded.${name}`, design.rounded?.[name], resolve(root, root[prop]));
}
for (const name of Object.keys(design.rounded ?? {})) if (!['none', 'frame', 'control', 'pill'].includes(name)) problems.push(`rounded.${name}: not a radius of tokens.css`);

// Spacing
for (let n = 1; n <= 9; n++) { compared++; same(`spacing.space-${n}`, design.spacing?.[`space-${n}`], root[`--space-${n}`]); }
for (const [name, value] of [['space-section', root['--space-section']], ['space-subsection', root['--space-subsection']], ['gutter', root['--gutter']], ['gutter-narrow', narrow['--gutter']], ['measure', root['--measure']], ['content-width-home', root['--content-width-home']], ['header-height', root['--header-height']]]) {
  compared++;
  same(`spacing.${name}`, design.spacing?.[name], value);
}

// Type
for (const [lang, decls] of [['en', root], ['ja', { ...root, ...ja }]]) {
  for (const role of ['h1', 'h2', 'h3', 'body', 'nav', 'caption']) {
    const t = design.typography?.[lang]?.[role];
    if (!t) { problems.push(`typography.${lang}.${role}: missing`); continue; }
    compared += 2;
    same(`typography.${lang}.${role}.fontSize`, t.fontSize, resolve(decls, decls[`--text-${role}`]));
    same(`typography.${lang}.${role}.lineHeight`, t.lineHeight, resolve(decls, decls[`--leading-${role}`]));
  }
}
// Weights and families: h1 and h2 take --weight-heading, h3 --weight-h3,
// body, nav and caption 400; each family is the first family of its stack
// (English --font-latin, Japanese --font-ja-faces, code --font-mono-face).
const firstFamily = (value) => String(value ?? '').split(',')[0].trim().replace(/^"(.*)"$/, '$1').replace(/ Variable$/, '');
const weightOf = { h1: root['--weight-heading'], h2: root['--weight-heading'], h3: root['--weight-h3'], body: '400', nav: '400', caption: '400' };
for (const [lang, family] of [['en', firstFamily(root['--font-latin'])], ['ja', firstFamily(root['--font-ja-faces'])]]) {
  for (const role of ['h1', 'h2', 'h3', 'body', 'nav', 'caption']) {
    const t = design.typography?.[lang]?.[role];
    if (!t) continue;
    compared += 2;
    same(`typography.${lang}.${role}.fontWeight`, t.fontWeight, weightOf[role]);
    same(`typography.${lang}.${role}.fontFamily`, t.fontFamily, family);
  }
}
compared += 2;
same('typography.code.fontFamily', design.typography?.code?.fontFamily, firstFamily(root['--font-mono-face']));
same('typography.code.fontWeight', design.typography?.code?.fontWeight, '400');
compared += 2;
same('typography.code.fontSize', design.typography?.code?.fontSize, resolve(root, root['--text-code']));
same('typography.code.lineHeight', design.typography?.code?.lineHeight, resolve(root, root['--leading-code']));

// The home pages, whose sizes depend on the window: home.css sets them again
// at each width at which the layout changes, in em of 16 px.
const PC_EM = 1440 / 16, sizes = {};
for (const [key, decls] of tokenBlocks(path.join(SITE, 'src/home-page/home.css'))) {
  const [media, selector] = key.split('|'), from = /^\(min-width: ([\d.]+)em\)$/.exec(media);
  if (selector === ':root[data-home]' && (!media || (from && Number(from[1]) <= PC_EM))) Object.assign(sizes, decls);
}
const HOME_ROLES = ['title', 'heading', 'ruby', 'prompt', 'button', 'command', 'small'];
for (const role of HOME_ROLES) {
  const t = design.typography?.home?.[role] ?? {};
  compared += 2;
  same(`typography.home.${role}.fontSize`, t.fontSize, sizes[`--${role}`]);
  same(`typography.home.${role}.fontWeight`, t.fontWeight, block(HOME)['--weight-home']);
}
for (const role of Object.keys(design.typography?.home ?? {})) if (!HOME_ROLES.includes(role)) problems.push(`typography.home.${role}: not a role that this check compares`);
// The samples of paint, and the paints that they stand for
for (const [scheme, colors] of Object.entries(SAMPLES)) {
  compared++;
  const got = Object.values(design.pictures?.paint?.[scheme] ?? {}).join(' ');
  if (got !== colors.join(' ')) problems.push(`pictures.paint.${scheme}: DESIGN.md says ${got || '(nothing)'}, src/home-page/engine/paint.js has ${colors.join(' ')}`);
}

// Motion: a change of state, the lights of the first act, from the last of
// their animations to end, a run of the engine and a new paint
const lights = [...fs.readFileSync(path.join(SITE, 'src/home-page/home.css'), 'utf8').matchAll(/animation: light-\S+ ([\d.]+)s .*?([\d.]+)s both;/g)].map((m) => Number(m[1]) + Number(m[2]));
const milliseconds = (seconds) => `${Math.round(seconds * 1000)}ms`;
for (const [name, got] of [['state-change', root['--duration-short']], ['first-act', milliseconds(Math.max(...lights))], ['rev', milliseconds(CALM)], ['repaint', milliseconds(REPAINT)]]) {
  compared++;
  same(`motion.${name}.duration`, design.motion?.[name]?.duration, got);
}

for (const p of problems) console.log(p);
if (problems.length) {
  console.log(`check-design-md: ${problems.length} difference(s) between ${path.relative(SITE, designFile)} and ${path.relative(SITE, tokensFile)}`);
  process.exit(1);
}
console.log(`check-design-md: ok; ${compared} values of the front matter of ${path.relative(SITE, designFile)} (colors of both themes and of a page with data-home, radii, spacing, type sizes, line heights, weights and families, motion) are those of ${path.relative(SITE, tokensFile)}, and every color of tokens.css is in it`);

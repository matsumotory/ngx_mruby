// Check the static home pages, the documentation index and the edge-control
// guides ("The site" in AGENTS.md). It runs no browser, so that site.yml
// can run it before a deploy; check-home-interaction.mjs checks the same
// pages in the browsers, and check-home-3d.mjs the drawn engine.
//
// - The words (site/DESIGN.md, "The words of the home page"): the number of
//   characters of the first screen and of the page, no sentence besides the
//   prompt, and at most 20 links. The version numbers come from the git tags
//   and are not counted, so that a release cannot fail this check. The Ruby
//   of the scenes is counted on its own and stands in the repository word for
//   word. All of the words are in the faces of the page.
// - The prompt, the same in both places, and the command, the one of the
//   guide, whose commands the examples workflow runs.
// - The pictures: one of each act in the forms for every window, where the
//   scripts of the page look for them and for a page without scripts, one
//   description each for screen readers, and the engine that they were
//   rendered from.
// - The weight of what the page loads, and of all pictures together
//   (site/DESIGN.md, "The weight of the home page").
// - The links that the home pages used to hold: every guide, reference and
//   concept is linked from the documentation index in both languages.
//
//   node scripts/check-home.mjs [--dist DIR] [--repo DIR]
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { COMMAND, GUIDES, HOME, RUBY, plain } from '../src/home-page/text.mjs';
import { engineMark, isSameEngine } from './lib/home-stills.mjs';
import { elements, hasClass, readHtml, textContent } from './lib/html.mjs';
import { GITHUB_URL, HOME_PAGES, SITE_URL } from './lib/site.mjs';
import { latestPrereleaseTag, latestReleaseTag } from './lib/release-state.mjs';
import { repoTags } from './lib/release-notes.mjs';
import { examples } from './lib/proxy-examples.mjs';

const SITE = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');

function args() {
  const a = process.argv.slice(2);
  const out = { dist: path.join(SITE, 'dist'), repo: path.resolve(SITE, '..') };
  for (let i = 0; i < a.length; i++) {
    if (a[i] === '--dist') out.dist = path.resolve(a[++i]);
    else if (a[i] === '--repo') out.repo = path.resolve(a[++i]);
    else throw new Error(`unknown argument ${a[i]}`);
  }
  return out;
}

// The budget of site/DESIGN.md, "The words of the home page": characters
// without spaces and without version numbers, on a computer and on a phone.
// first: the header, the title, the buttons, the versions and the word for
// the paints. ruby: the lines of the three scenes, which the numbers of the
// page leave out. A change that needs more removes other words; it does not
// raise these numbers.
const BUDGET = {
  ja: { pc: { first: 110, page: 460 }, phone: { first: 100, page: 450 }, ruby: 250 },
  en: { pc: { first: 150, page: 625 }, phone: { first: 140, page: 615 }, ruby: 250 },
};
const MAX_LINKS = 20;
const MAX_HEADING = { ja: { h1: 24, h2: 18 }, en: { h1: 40, h2: 32 } };
// The budget of site/DESIGN.md, "The weight of the home page", in bytes as
// GitHub Pages sends them: start is the HTML, the styles and the face of the
// title. scripts is the JavaScript with everything that is loaded on the way
// down, but not the search, which loads when a reader opens it; first is the
// part of it that a reader loads who neither goes down nor presses anything.
const WEIGHT = { start: 72_000, first: 12_000, scripts: 72_000, faces: 65_000 };
// The most kB of a picture, by its width in pixels, and of a part of the first
// one, which has no width in its name
const PICTURE = {
  avif: { 804: 65, 960: 50, 1206: 120, 1280: 52, 1440: 82, 1536: 72, 1800: 106, 1920: 86, 2304: 131, 2880: 182, part: 8 },
  // One width of each, for a browser without AVIF
  webp: { 804: 82, 960: 22, 1280: 100, 1440: 122, 1536: 72, 2304: 130, part: 14 },
};
const PICTURES = 10_000_000; // all of them, in the repository and on the site

// A number with a unit of throughput or latency, or a percentage of faster
// or slower, in English or in Japanese.
const PERFORMANCE = /\b\d[\d,.]*\s*(k|K|M)?\s*(req\/s|requests?\s*(per|\/)\s*s(ec(ond)?)?|rps|qps|ops\/s|ms\b|µs|usec|instructions per request)|\b\d+(\.\d+)?\s*%\s*(faster|slower|quicker|less|more|fewer|lower|higher)|\b(faster|slower) than\b|[\d０-９][\d０-９,.，．]*\s*[万千億]?\s*(リクエスト|件|回)?\s*(毎秒|\/秒|／秒|ミリ秒|マイクロ秒)|[\d０-９]+(\.\d+)?\s*[%％]\s*(速|高速|遅|短|少な|多|減|増)|倍(速|高速)|より(速|高速|遅)い/;

// The text of each code block: Expressive Code renders each line as a
// div.ec-line inside <pre>.
function codeBlockTexts(tree) {
  return elements(tree)
    .filter((e) => e.tagName === 'pre')
    .map((pre) => {
      const lines = elements(pre).filter((e) => hasClass(e, 'ec-line'));
      return (lines.length ? lines.map((l) => textContent(l).replace(/\n$/, '')).join('\n') : textContent(pre)).replace(/\n$/, '');
    });
}

const linksIn = (tree) => elements(tree).filter((e) => e.tagName === 'a' && e.properties?.href);
const byClass = (tree, name) => elements(tree).find((e) => hasClass(e, name));
const byId = (tree, id) => elements(tree).find((e) => e.properties?.id === id);

// What a reader of a phone does not see, by the rules of site.css: the links
// that its header moves into the menu. In neither layout: the menu, the
// search dialog, and the link that takes the place of the first button
// without JavaScript.
const UNSEEN = {
  pc: () => false,
  phone: (e) => hasClass(e, 'header-link') && !hasClass(e, 'docs-link'),
};
const never = (e) => ['script', 'style', 'template', 'dialog', 'defs'].includes(e.tagName)
  || (e.properties?.hidden !== undefined && e.properties.hidden !== false)
  || ['sr-only', 'site-menu', 'site-skip-link', 'copy-link'].some((name) => hasClass(e, name));
// The nodes that a reader sees, in document order.
function seen(node, unseen) {
  if (node.type === 'element' && (never(node) || unseen(node))) return [];
  return [node, ...(node.children ?? []).flatMap((child) => seen(child, unseen))];
}
// Characters without spaces and without the version numbers of the tags.
const size = (text) => [...text.replace(/v\d+\.\d+\.\d+(-(alpha|beta|rc)\.\d+)?/g, '').replace(/\s/g, '')].length;
const words = (nodes) => nodes.filter((n) => n.type === 'text').map((n) => n.value).join(' ');
const inside = (tree, test) => new Set(elements(tree).filter(test).flatMap((e) => [e, ...elements(e)]));

function checkHome(tree, lang, { release, prerelease, developing, dist, repo }, problem) {
  const home = byClass(tree, 'home');
  const main = elements(tree).find((e) => e.tagName === 'main');
  const header = byClass(tree, 'site-header');
  const footer = byClass(tree, 'site-footer');
  const versions = home && elements(home).find((e) => e.properties?.dataBanner === 'versions');
  if (!home || !main || !header || !footer || !versions) {
    problem('the header, the home content, its versions or the footer is missing');
    return null;
  }
  // What is in a template is not on the page until a reader asks for it.
  const kept = inside(home, (e) => e.tagName === 'template');
  const nodes = elements(home).filter((e) => !kept.has(e));
  const t = HOME[lang];
  const prefix = lang === 'ja' ? '/ja' : '';

  // The parts in their order, each named by a heading of its own
  const scenes = Object.keys(t.scenes);
  const parts = ['_top', ...scenes.map((name) => `scene-${name}`), 'agent-title', 'docker-title'];
  const sections = nodes.filter((e) => e.tagName === 'section');
  const order = sections.map((e) => String(e.properties.ariaLabelledBy));
  if (order.join() !== parts.join()) problem(`the sections are ${order.join(', ')}, expected ${parts.join(', ')}`);
  for (const [i, section] of sections.entries()) {
    const heading = byId(section, order[i]);
    const tag = i ? 'h2' : 'h1', most = MAX_HEADING[lang][tag];
    if (heading?.tagName !== tag) problem(`#${order[i]} must name its section as its heading`);
    else if (!hasClass(heading, 'sr-only') && size(textContent(heading)) > most) problem(`the heading "${textContent(heading)}" has more than ${most} characters`);
  }
  if (!sections[0] || !elements(sections[0]).includes(versions)) problem('the versions must stand in the first act, with the title and the buttons');

  // The words
  const counts = {};
  const ruby = inside(home, (e) => hasClass(e, 'ruby'));
  const isWord = (e) => !ruby.has(e);
  const count = (trees, layout) => trees.filter(Boolean).flatMap((e) => seen(e, (node) => UNSEEN[layout](node) || !isWord(node)));
  for (const layout of ['pc', 'phone']) {
    const limit = BUDGET[lang][layout];
    const first = count([header, sections[0]], layout), page = count([header, main, footer], layout);
    const got = { first: size(words(first)), page: size(words(page)), links: page.filter((n) => n.tagName === 'a' && n.properties?.href).length };
    counts[layout] = got;
    if (got.first > limit.first) problem(`the first screen has ${got.first} characters (${layout}), over ${limit.first} (site/DESIGN.md, "The words of the home page")`);
    if (got.page > limit.page) problem(`the page has ${got.page} characters (${layout}), over ${limit.page} (site/DESIGN.md, "The words of the home page")`);
    if (got.links > MAX_LINKS) problem(`the page has ${got.links} links (${layout}), over ${MAX_LINKS} (site/DESIGN.md, "The words of the home page")`);
  }
  // Besides the prompt no sentence, list or image: a painted layer holds the
  // pictures, and a description of each act is for screen readers only.
  const painted = inside(home, (e) => e.properties?.dataPaint !== undefined);
  const shown = byId(home, 'home-shown-prompt');
  const prompt = byId(home, 'home-prompt');
  const descriptions = nodes.filter((e) => e.tagName === 'p' && hasClass(e, 'sr-only'));
  const allowed = (e) => e === shown || e === prompt || descriptions.includes(e) || (e.tagName === 'img' && painted.has(e) && e.properties.alt === '');
  const extra = nodes.filter((e) => ['p', 'li', 'dl', 'table', 'figcaption', 'blockquote', 'details', 'img', 'pre'].includes(e.tagName) && !allowed(e));
  if (extra.length) problem(`the home page holds ${[...new Set(extra.map((e) => `<${e.tagName}>`))].join(', ')}: it has no sentence, list or image besides the prompt (site/DESIGN.md, "The words of the home page")`);
  for (const e of nodes.filter((node) => node.properties?.dataPaint !== undefined)) {
    if (String(e.properties.ariaHidden) !== 'true') problem(`a painted layer (${e.properties.className}) is not hidden from screen readers`);
    if (textContent(e).trim() || elements(e).some((node) => ['a', 'button', 'input'].includes(node.tagName))) problem(`a painted layer (${e.properties.className}) holds a word or a control`);
  }

  // The Ruby of the scenes, the decision itself: it stands in its source
  for (const name of scenes) {
    const code = elements(byClass(home, `scene-${name}`) ?? {}).find((e) => hasClass(e, 'ruby'));
    const { file, lines } = RUBY[name];
    if (!code || textContent(code) !== lines.map(plain).join(' ')) problem(`the scene ${name} does not show its Ruby (RUBY in src/home-page/text.mjs)`);
    const source = fs.readFileSync(path.join(repo, file), 'utf8');
    for (const line of lines.map(plain)) if (!source.includes(line)) problem(`"${line}" is not in ${file}`);
  }
  const rubySize = size(Object.values(RUBY).flatMap(({ lines }) => lines.map(plain)).join(''));
  if (rubySize > BUDGET[lang].ruby) problem(`the Ruby of the scenes has ${rubySize} characters, over ${BUDGET[lang].ruby}`);

  // The faces of the page hold its words, those of the pressed buttons
  // included. A character outside them would come from another face.
  const chars = new Set(fs.readFileSync(path.join(SITE, 'src/home-page/fonts/chars.txt'), 'utf8'));
  const missing = new Set([...words(seen(home, () => false)), ...t.copied, ...t.failed].filter((c) => c.trim() && !chars.has(c)));
  if (missing.size) problem(`src/home-page/fonts/chars.txt lacks ${[...missing].join(' ')}: add them and run subset.sh there`);

  // The prompt
  const text = prompt ? textContent(prompt) : '';
  if (!text || !shown || textContent(shown) !== text) problem('the prompt over the page and the prompt on its plate must be the same text');
  const index = `${SITE_URL}${prefix}/llms.txt`;
  const urls = text.match(/https:\/\/\S+/g) ?? [];
  if (urls.join() !== index) problem(`the prompt must name ${index}, followed by a space, and no other URL; it names ${urls.join(' ') || 'none'}`);
  if (!fs.existsSync(path.join(dist, prefix, 'llms.txt'))) problem(`the prompt names ${index}, which the build does not have`);
  const buttons = nodes.filter((e) => e.tagName === 'button' && e.properties.dataCopy);
  const targets = buttons.map((e) => String(e.properties.dataCopy));
  if (targets.join() !== 'home-prompt,home-prompt,home-command') problem(`the copy buttons copy ${targets.join(', ')}, expected the prompt twice and the command`);
  const others = nodes.filter((e) => e.tagName === 'button' && !e.properties.dataCopy && !hasClass(e, 'halt'));
  if (others.length) problem('a button that neither copies nor stops the motion');
  const labels = buttons.slice(0, 2).map((e) => textContent(e).trim());
  if (!labels[0] || labels[0] !== labels[1]) problem(`the two buttons of the prompt say "${labels.join('" and "')}", not the same`);
  // Without JavaScript nothing can copy: the link leads to the plate and has its name.
  const fallback = byClass(home, 'copy-link');
  const plate = byId(home, 'agent-title');
  if (fallback?.properties.href !== '#agent' || !plate || textContent(fallback).trim() !== textContent(plate).trim()) problem('a link to #agent with the name of the plate must take the place of the first button without JavaScript');

  // The command, in the words of the guide
  const command = byId(home, 'home-command');
  if (!command || textContent(command) !== COMMAND.join(' ')) problem(`the command is "${command ? textContent(command) : ''}", not "${COMMAND.join(' ')}"`);
  const guide = fs.readFileSync(path.join(repo, lang === 'ja' ? 'docs/ja/guides/agent-proxy.md' : 'docs/guides/agent-proxy.md'), 'utf8');
  if (!guide.includes(COMMAND.map((line) => line.replace(/ &&$/, '')).join('\n'))) problem('the command differs from the commands of the model API proxy guide');

  // The links. check-built-links.mjs checks that they lead somewhere.
  const inVersions = new Set(linksIn(versions));
  const want = ['#agent', '#docker', ...scenes.map((name) => prefix + GUIDES[lang][name]), `${prefix}/guides/agent-proxy/#${t.nextAnchor}`];
  const hrefs = linksIn(home).filter((a) => !inVersions.has(a)).map((a) => String(a.properties.href));
  if (hrefs.join(' ') !== want.join(' ')) problem(`the links are ${hrefs.join(' ')}, expected ${want.join(' ')}`);
  const named = linksIn(versions).map((a) => `${textContent(a)} ${a.properties.href}`);
  const wantVersions = [
    ...(developing && prerelease ? [`${prerelease} ${GITHUB_URL}/releases/tag/${prerelease}`] : []),
    `${release} ${developing ? `/v2${prefix}/` : `${GITHUB_URL}/releases/tag/${release}`}`,
  ];
  // docs/releases/README.md, "The GitHub release", reads the attributes.
  const attributes = linksIn(versions).map((a) => String(a.properties.dataPrerelease ?? a.properties.dataRelease));
  if (attributes.join() !== [developing && prerelease, release].filter(Boolean).join()) problem(`the versions have data-prerelease and data-release ${attributes.join(', ')}`);
  if (named.join() !== wantVersions.join()) problem(`the page names ${named.join(', ')}, expected ${wantVersions.join(', ')} from the git tags`);

  // The pictures: for each act and scene one with a tall and a wide form,
  // whose files have the same name but for the form. head.js takes the ones
  // whose template ends with -low for a low window: they have one form.
  const pictureOf = (picture, isLow) => {
    const names = new Set(), forms = new Set(), sources = elements(picture).filter((e) => e.properties?.srcSet || e.properties?.src);
    for (const item of sources.flatMap((e) => String(e.properties.srcSet ?? e.properties.src).split(','))) {
      const href = item.trim().split(' ')[0], at = path.join(dist, href);
      const [, kind, form, name, width = 'part', type] = /\/([a-z]+\d?)-(phone|short|bare|pc)(?:-([a-z]+|\d))?(?:-(\d{3,}))?\.[^/]*\.(avif|webp)$/.exec(href) ?? [];
      names.add(name ? `${kind} ${name}` : kind);
      forms.add(form);
      const kilobytes = fs.existsSync(at) ? fs.statSync(at).size / 1000 : Infinity, most = PICTURE[type]?.[width];
      if (!(kilobytes <= most)) problem(`${href} has ${kilobytes.toFixed(1)} kB, over ${most ?? 'an unknown limit'} (site/DESIGN.md, "The weight of the home page")`);
    }
    if (names.size !== 1 || (isLow ? forms.size !== 1 : !forms.has('phone') || !forms.has('pc'))) problem(`a picture has the forms ${[...forms].join(', ')} of ${[...names].join(', ')}: it needs ${isLow ? 'one' : 'a tall and a wide one'} of the same`);
    if (sources.at(-1)?.tagName !== 'img') problem(`the picture ${[...names].join()} shows nothing in a window that has none of its forms`);
    return [...names].join();
  };
  const picturesIn = (node, isLow = false) => elements(node).filter((e) => e.tagName === 'picture').map((e) => pictureOf(e, isLow));
  const expect = (what, got, want) => {
    if (got.join() !== want.join()) problem(`${what} has the pictures ${got.join(', ')}, expected ${want.join(', ')}`);
  };
  const [firstScheme, ...schemes] = Object.keys(t.schemes), still = scenes.map((_, i) => `decide ${i + 1}`);
  const templates = elements(home).filter((e) => e.tagName === 'template');
  expect('the page without scripts', nodes.filter((e) => e.tagName === 'picture').map((e) => pictureOf(e)), [`see ${firstScheme}`, ...still, 'hand full']);
  expect('the page of pictures', templates.filter((e) => e.properties.dataStill !== undefined).flatMap((e) => picturesIn(e)), [...still, 'hand full']);
  expect('the cover', templates.filter((e) => e.properties.dataLayers !== undefined).flatMap((e) => picturesIn(e)), ['base', 'face', 'strip', 'beam'].map((layer) => `hand ${layer}`));
  const waiting = new Map(templates.filter((e) => e.properties.dataPicture).map((e) => [String(e.properties.dataPicture), e]));
  for (const [name, want] of [
    ['dark', ['dark']], ['lights', [`see ${firstScheme}`, 'gem0', 'beam0', 'gem1']],
    ...[firstScheme, ...schemes].map((scheme) => [`see-${scheme}`, [`see ${scheme}`]]),
  ]) {
    for (const [key, isLow] of [[name, false], [`${name}-low`, true]]) {
      if (waiting.has(key)) expect(`the template ${key}`, picturesIn(waiting.get(key), isLow), want);
      else problem(`the template ${key} is missing, which head.js looks for`);
      waiting.delete(key);
    }
  }
  if (waiting.size) problem(`no script looks for the templates ${[...waiting.keys()].join(', ')}`);
  for (const [i, section] of sections.slice(0, 1 + scenes.length).entries()) {
    const own = descriptions.filter((e) => elements(section).includes(e));
    const wantText = i ? t.shows[scenes[i - 1]] : t.engine;
    if (own.length !== 1 || textContent(own[0]) !== wantText) problem(`${order[i]} needs the one description of its picture for screen readers`);
  }
  // SMIL would run outside the rules of motion, and an image would load.
  for (const e of nodes.filter((node) => node.tagName === 'svg').flatMap((svg) => elements(svg))) if (/^(animate|animatemotion|animatetransform|set|image|foreignobject|filter)$/i.test(e.tagName)) problem(`a drawing holds <${e.tagName}> (site/DESIGN.md, "The pictures of the home page")`);

  const said = words(seen(home, () => false));
  const figure = PERFORMANCE.exec(said);
  if (figure) problem(`a performance figure: "${said.slice(Math.max(0, figure.index - 40), figure.index + 40).replace(/\s+/g, ' ')}" (site/DESIGN.md, "The words of the home page")`);
  return counts;
}

// ---- What the page loads ----
const zipped = (file) => zlib.gzipSync(fs.readFileSync(file), { level: 9 }).length;
/** The bytes of a page, for the limits of WEIGHT */
function weigh(html, dist) {
  const source = fs.readFileSync(html, 'utf8'), file = (href) => path.join(dist, href.split(/[?#]/)[0]);
  const sheets = [...source.matchAll(/<link\b[^>]*rel="stylesheet"[^>]*>/g)].filter(([tag]) => !/media="print"/.test(tag)).map(([tag]) => file(/href="([^"]+)"/.exec(tag)[1]));
  const scripts = new Set(), later = new Set();
  const follow = (at, into) => {
    if (scripts.has(at) || later.has(at)) return;
    into.add(at);
    const code = fs.readFileSync(at, 'utf8');
    for (const [, next] of code.matchAll(/(?:from|import)\s*["'](\.[^"']+\.js)["']/g)) follow(path.join(path.dirname(at), next), into);
    for (const [, next] of code.matchAll(/import\([`"'](\.[^`"']+\.js)[`"']/g)) waiting.push(path.join(path.dirname(at), next));
  };
  const waiting = [];
  for (const [, href] of source.matchAll(/<script\b[^>]*type="module"[^>]*src="([^"]+)"/g)) follow(file(href), scripts);
  // What is loaded on the way down, but not the dialog of the search
  while (waiting.length) {
    const next = waiting.shift();
    if (!/^ui-core\b/.test(path.basename(next))) follow(next, later);
  }
  const css = sheets.map((sheet) => fs.readFileSync(sheet, 'utf8')).join('\n');
  const own = [...new Set([...css.matchAll(/url\(["']?([^"')]*(?:zen-kaku|ngx-mono|barlow)[^"')]*\.woff2)/g)].map((m) => path.basename(m[1])))].map((name) => path.join(dist, '_astro', name));
  const title = own.filter((face) => /zen-kaku/.test(face));
  const bytes = (files, measure) => files.reduce((sum, at) => sum + measure(at), 0), length = (at) => fs.statSync(at).size;
  return {
    start: zipped(html) + bytes(sheets, zipped) + bytes(title, length), first: bytes([...scripts], zipped),
    scripts: bytes([...scripts, ...later], zipped), faces: bytes(own, length),
  };
}

function checkExamples(tree, problem) {
  const content = byClass(tree, 'site-markdown-content') ?? {};
  const expected = ['route', 'usage', 'budget'].flatMap(id => [examples[id].nginx.code, examples[id].ruby.code].map(code => code.trimEnd()));
  if (codeBlockTexts(content).join('\0') !== expected.join('\0')) problem('the six visible snippets must match their nginx/Ruby sources in routing, usage and budget order');
  // A guide may end with a separate next-step heading. The introduction
  // names the three code examples, each of which owns an nginx/Ruby pair.
  const sections = [];
  for (const node of elements(content)) {
    if (node.tagName === 'h2') sections.push({ id: node.properties?.id, blocks: 0 });
    else if (node.tagName === 'pre' && sections.length) sections.at(-1).blocks++;
  }
  const codeSections = sections.filter(section => section.blocks);
  const introduction = content.children?.find(e => e.tagName === 'ol') ?? {};
  const stages = linksIn(introduction).map(a => decodeURIComponent(String(a.properties.href).replace(/^#/, '')));
  if (codeSections.length !== 3 || codeSections.some(section => section.blocks !== 2) || stages.length !== 3 || stages.join() !== codeSections.map(section => section.id).join()) problem('the three introduction links must target the three nginx/Ruby pair headings in request order');
  if (elements(content).some(e => e.tagName === 'details')) problem('the guide snippets must be readable without disclosure');
  const hrefs = linksIn(content).map(a => a.properties.href);
  for (const [id, example] of Object.entries(examples)) for (const href of [example.nginx.href, example.ruby.href, example.test]) {
    if (!hrefs.includes(href)) problem(`${id}: missing original source or integration test link to ${href}`);
  }
}

async function main() {
  const opt = args();
  const problems = [];
  let guideLinks = 0;
  const release = latestReleaseTag(opt.repo);
  const prerelease = latestPrereleaseTag(opt.repo);
  const developing = !repoTags(opt.repo).includes('v3.0.0');
  const stills = path.join(SITE, 'src/home-page/stills');
  const pictures = fs.readdirSync(stills).reduce((sum, name) => sum + fs.statSync(path.join(stills, name)).size, 0);
  if (pictures > PICTURES) problems.push(`the pictures of src/home-page/stills/ weigh ${pictures} bytes, over ${PICTURES} (site/DESIGN.md, "The weight of the home page")`);
  // The pages that the documentation index has to link: every guide,
  // reference and concept.
  const indexed = JSON.parse(fs.readFileSync(path.join(SITE, 'generated/pages.json'), 'utf8'))
    .filter((page) => page.lang === 'en' && /^(guides|reference|concepts)\//.test(page.route)).map((page) => `/${page.route}/`);
  const counts = [], weights = [];
  let indexOutline;
  for (const [i] of HOME_PAGES.entries()) {
    const lang = i === 0 ? 'en' : 'ja';
    const route = lang === 'en' ? '' : 'ja';
    const html = path.join(opt.dist, route, 'index.html');
    const where = route ? '/ja/' : '/';
    if (!fs.existsSync(html)) {
      problems.push(`${where}: missing in ${opt.dist}`);
      continue;
    }
    const count = checkHome(readHtml(html), lang, { release, prerelease, developing, ...opt }, (message) => problems.push(`${where}: ${message}`));
    if (count) counts.push(`${where} ${count.pc.first} and ${count.pc.page} characters with ${count.pc.links} links (phone ${count.phone.first}, ${count.phone.page}, ${count.phone.links})`);
    const weight = weigh(html, opt.dist);
    for (const [part, bytes] of Object.entries(weight)) {
      if (!bytes) problems.push(`${where}: nothing was weighed as ${part}`);
      else if (bytes > WEIGHT[part]) problems.push(`${where}: ${part} weighs ${bytes} bytes, over ${WEIGHT[part]} (site/DESIGN.md, "The weight of the home page")`);
    }
    weights.push(`${where} ${Object.entries(weight).map(([part, bytes]) => `${part} ${(bytes / 1000).toFixed(1)}`).join(', ')}`);
    // Keep the same tasks in the same heading groups in both indexes, with
    // a link to every guide, reference and concept.
    const directory = byClass(readHtml(path.join(opt.dist, route, 'docs/index.html')), 'site-markdown-content');
    const outline = elements(directory).flatMap(node => {
      if (/^h[1-6]$/.test(node.tagName)) return [node.tagName];
      if (node.tagName !== 'a' || !node.properties.href?.startsWith('/')) return [];
      return [node.properties.href.split('#')[0].replace(/^\/ja\//, '/')];
    });
    for (const page of indexed) if (!outline.includes(page)) problems.push(`${where}docs/: no link to ${page} (AGENTS.md, "Presenting v3")`);
    if (outline.includes('h1') || !outline.includes('h3')) problems.push(`${where}docs/: unexpected task hierarchy`);
    if (indexOutline && indexOutline.join() !== outline.join()) problems.push('the English and Japanese documentation indexes group different tasks');
    indexOutline = outline;
    const guide = path.join(opt.dist, route, 'guides/proxy-examples/index.html');
    const guideRoute = `${where}guides/proxy-examples/`;
    if (!fs.existsSync(guide)) problems.push(`${guideRoute}: missing relocated examples`);
    else checkExamples(readHtml(guide), message => problems.push(`${guideRoute}: ${message}`));
  }
  // The guides link every row of the ledger once (docs/guides/edge-control.md
  // and docs/ja/guides/edge-control.md): the English guide with the row
  // name of the ledger, the Japanese guide with 「…」の行を英語で読む：
  // followed by that name.
  const ledgerRows = new Map([...fs.readFileSync(path.join(opt.repo, 'docs/proposals/edge-control.md'), 'utf8').matchAll(/^\| <a id="(row-[^"]+)"><\/a>\[([^\]]+)\]\(#/gm)].map((m) => [m[1], m[2]]));
  for (const [route, ja] of [['guides/edge-control', false], ['ja/guides/edge-control', true]]) {
    const html = path.join(opt.dist, route, 'index.html');
    if (!fs.existsSync(html)) {
      problems.push(`/${route}/: missing in ${opt.dist}`);
      continue;
    }
    const content = elements(readHtml(html)).find((e) => hasClass(e, 'site-markdown-content'));
    const seen = new Set();
    for (const a of elements(content ?? {}).filter((e) => e.tagName === 'a' && /\/docs\/proposals\/edge-control\.md#row-/.test(String(e.properties?.href ?? '')))) {
      const fragment = String(a.properties.href).split('#')[1];
      const text = textContent(a).trim().replace(/\s+/g, ' ');
      // The English guide names the row as the ledger does; the Japanese
      // guide reads 「…」の行を英語で読む：<the name of the row in the
      // ledger>.
      const row = ledgerRows.get(fragment);
      guideLinks++;
      seen.add(fragment);
      if (!row) problems.push(`/${route}/: a link leads to #${fragment}, which is not a row of the ledger`);
      else if (!ja && text !== row) problems.push(`/${route}/: the link to #${fragment} says "${text}", not "${row}", the name of the row in the ledger`);
      else if (ja && !(/^「[^」]+」の行を英語で読む：/.test(text) && text.endsWith(`：${row}`))) problems.push(`/${route}/: the link to #${fragment} says "${text}", not 「…」の行を英語で読む：${row}`);
    }
    for (const id of ledgerRows.keys()) if (!seen.has(id)) problems.push(`/${route}/: no link to the row #${id} of the ledger`);
  }
  // The rendered pictures and the drawn engine take each other's place.
  const { engine: rendered } = JSON.parse(fs.readFileSync(path.join(SITE, 'src/home-page/stills/source.json'), 'utf8')), engine = await engineMark();
  if (!isSameEngine(rendered, engine)) problems.push(`the pictures of src/home-page/stills/ show another engine (source.json: ${JSON.stringify(rendered)}, src/home-page/engine/: ${JSON.stringify(engine)}): render them again`);

  for (const p of problems) console.log(p);
  if (problems.length) {
    console.log(`check-home: ${problems.length} problem(s); ${HOME_PAGES.length} home pages`);
    process.exit(1);
  }
  console.log(`check-home: ok; first screen and page of ${counts.join('; ')}; kB of ${weights.join('; ')}; both documentation indexes link the ${indexed.length} guides, references and concepts; two guides preserve all six source snippets and their source/test links; ${guideLinks} edge-control guide links match the ledger`);
}

await main();

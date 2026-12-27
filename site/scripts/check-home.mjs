// Check the static home pages, the documentation index and the edge-control
// guides ("The site" in AGENTS.md). It runs no browser, so that site.yml
// can run it before a deploy; check-home-interaction.mjs checks the same
// pages in the browsers, and check-home-3d.mjs the drawn engine.
//
// - The words (site/DESIGN.md, "The words of the home page"): the number of
//   characters of the first screen and of the page, no sentence besides the
//   asks, and at most 20 links. The version numbers come from the git tags
//   and are not counted, so that a release cannot fail this check. The Ruby
//   of the scenes is counted on its own and stands in the repository word for
//   word. All of the words are in the faces of the page.
// - The asks (site/DESIGN.md, "The asks of the home page"): the same ones in
//   both languages, on the cover and in the menu, short enough to be read
//   before they are copied, and every page that they name is in the build.
//   What can be pressed leads to an ask, and a button copies the one of its
//   own row.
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
import { ASKS, OWN, SCENE_ASKS, askText } from '../src/home-page/asks.mjs';
import { HOME, RUBY, plain } from '../src/home-page/text.mjs';
import { engineMark, isSameEngine } from './lib/home-stills.mjs';
import { elements, hasClass, readHtml, textContent } from './lib/html.mjs';
import { claudeLink, codexLink } from './lib/page-actions.mjs';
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
// first: the header, the title, what can be pressed, the versions and the word
// for the paints. page: that, the headings of the scenes, the plate with the
// titles of its asks, and the footer. The Ruby of the scenes and the text of
// the ask that is open have limits of their own. A change that needs more
// removes other words; it does not raise these numbers.
const BUDGET = {
  ja: { pc: { first: 100, page: 335 }, phone: { first: 95, page: 310 }, ruby: 250 },
  en: { pc: { first: 130, page: 550 }, phone: { first: 125, page: 515 }, ruby: 250 },
};
// The title and the text of an ask, as it is copied, with its spaces
const MAX_ASK = { ja: { title: 14, text: 300 }, en: { title: 28, text: 620 } };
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
const allOf = (tree, name) => elements(tree).filter((e) => hasClass(e, name));
const byClass = (tree, name) => allOf(tree, name)[0];
const byId = (tree, id) => elements(tree).find((e) => e.properties?.id === id);

// What a reader of a phone does not see, by the rules of home.css and ask.css:
// the word before the paints, and the links that open an app of a computer.
const UNSEEN = {
  pc: () => false,
  phone: (e) => e.properties?.id === 'schemes-name' || e.properties?.dataApp !== undefined,
};
const never = (e) => ['script', 'style', 'template', 'defs'].includes(e.tagName)
  || (e.properties?.hidden !== undefined && e.properties.hidden !== false)
  || ['sr-only', 'site-skip-link'].some((name) => hasClass(e, name));
// The nodes that a reader sees, in document order. Of a row that is closed, that is its title.
function seen(node, unseen) {
  if (node.type === 'element' && (never(node) || unseen(node))) return [];
  const isClosed = node.tagName === 'details' && !node.properties.open;
  const children = (node.children ?? []).filter((child) => !isClosed || child.tagName === 'summary');
  return [node, ...children.flatMap((child) => seen(child, unseen))];
}
// Characters without spaces and without the version numbers of the tags.
const size = (text) => [...text.replace(/v\d+\.\d+\.\d+(-(alpha|beta|rc)\.\d+)?/g, '').replace(/\s/g, '')].length;
const words = (nodes) => nodes.map((n) => (n.type === 'text' ? n.value : n.properties?.placeholder)).filter(Boolean).join(' ');
const inside = (tree, test) => new Set(elements(tree).filter(test).flatMap((e) => [e, ...elements(e)]));

/** The texts of the asks, before they are on a page */
function checkAsks(dist, repo, problem) {
  const lines = (lang) => Object.entries(ASKS[lang]).map(([id, [, text]]) => `${id} ${text.length}`);
  if (lines('ja').join() !== lines('en').join()) problem(`the two languages have other asks, or an ask with another number of lines: ${lines('ja').join(', ')}, and ${lines('en').join(', ')}`);
  if (OWN.ja.rest.length !== OWN.en.rest.length) problem('the text around the own words of a reader has another number of lines in the other language');
  for (const id of SCENE_ASKS) if (!ASKS.en[id]) problem(`there is no ask ${id} for its scene`);
  for (const lang of ['en', 'ja']) {
    const texts = Object.entries(ASKS[lang]).map(([id, [title]]) => [id, title, askText(lang, id)]);
    for (const [id, title, text] of texts) {
      for (const [part, got] of Object.entries({ title, text })) {
        const most = MAX_ASK[lang][part], length = [...got].length;
        if (length > most) problem(`the ${part} of the ask ${id} (${lang}) has ${length} characters, over ${most}`);
      }
      for (const [version] of text.matchAll(/\bv\d+\.\d+\.\d+(-[a-z]+\.\d+)?/g)) if (!repoTags(repo).includes(version)) problem(`the ask ${id} (${lang}) names ${version}, which is not released`);
    }
    // A URL ends at a space or at the end of its line, so what follows it would be a part of it here.
    const { first, goal, open, rest } = OWN[lang];
    for (const [id, , text] of [...texts, ['of the reader', '', [first, goal, open, ...rest].join('\n')]]) {
      const urls = text.match(/https?:\/\/\S+/g) ?? [];
      if (!urls.length) problem(`the ask ${id} (${lang}) names no page for the agent to read`);
      for (const url of urls) {
        const file = url.startsWith(`${SITE_URL}/`) && path.join(dist, decodeURI(url.slice(SITE_URL.length)));
        if (!file || !fs.existsSync(file) || !fs.statSync(file).isFile()) problem(`the ask ${id} (${lang}) names ${url}, which is not a file of the build with a space after it`);
        else if (url.includes('/ja/') !== (lang === 'ja')) problem(`the ask ${id} (${lang}) names ${url}, a page in the other language`);
      }
    }
  }
}

/** A plate with the asks: the one on the cover, or the one in the menu */
function checkPlate(home, id, lang, problem) {
  const plate = byId(home, id);
  if (!plate) {
    problem(`the plate #${id} is missing`);
    return;
  }
  const say = (message) => problem(`#${id}: ${message}`), t = HOME[lang];
  const [own, ...rows] = elements(plate).filter((e) => e.tagName === 'details');
  if (!own || !hasClass(own, 'own') || own.properties.hidden === undefined) say('the row for the own words of the reader comes first and is hidden until there are some');
  const names = new Set([own, ...rows].map((row) => String(row?.properties.name)));
  if (names.size !== 1) say(`its rows have the names ${[...names].join(', ')}: with one name, one row closes the other`);
  const opened = rows.filter((row) => row.properties.open).length, isFirstOpen = !!rows[0]?.properties.open;
  if (id === 'agent' ? opened !== 1 || !isFirstOpen : opened) say(id === 'agent' ? 'its first row alone is open' : 'its rows are closed until the menu opens');
  const asks = Object.entries(ASKS[lang]);
  if (rows.length !== asks.length) say(`it has ${rows.length} rows for ${asks.length} asks`);
  for (const [i, row] of rows.entries()) {
    const [ask, [title]] = asks[i] ?? ['', ['']], summary = elements(row).find((e) => e.tagName === 'summary');
    if (!ask) continue;
    if (!summary || textContent(summary).trim() !== title) say(`the row ${i + 1} is "${summary ? textContent(summary).trim() : ''}", not "${title}"`);
    const text = byClass(row, 'ask-text');
    if (!text || textContent(text) !== askText(lang, ask)) say(`the row "${title}" does not show the text of asks.mjs`);
    // ask.js writes the text into these links (check-home-interaction.mjs).
    const apps = elements(row).filter((e) => e.tagName === 'a').map((a) => a.properties.dataApp);
    if (apps.join(' ') !== [claudeLink(''), codexLink('')].join(' ')) say(`the links of "${title}" open ${apps.join(' ')}, not the two apps of page-actions.mjs`);
  }
  for (const row of [own, ...rows].filter(Boolean)) {
    const buttons = elements(row).filter((e) => e.tagName === 'button'), text = byClass(row, 'ask-text');
    if (buttons.length !== 1 || !text?.properties.id || buttons[0].properties.dataCopy !== text.properties.id) say(`the button of a row copies ${buttons.map((e) => e.properties.dataCopy).join(', ')}, not the text of its own row, ${text?.properties.id}`);
    else if (textContent(buttons[0]).trim() !== t.copy) say(`a button says "${textContent(buttons[0]).trim()}", not "${t.copy}"`);
  }
  const form = byClass(plate, 'intake'), field = form && elements(form).find((e) => e.tagName === 'input'), send = form && elements(form).find((e) => e.tagName === 'button');
  if (!field || field.properties.placeholder !== t.goal || !field.properties.ariaLabel || send?.properties.type !== 'submit' || !send.properties.ariaLabel) say('it needs the field for the own words of the reader and the button that takes them, both with names');
  if (form?.properties.dataOwn !== JSON.stringify(OWN[lang])) say('the text around the own words of the reader is not the one of asks.mjs');
}

function checkHome(tree, lang, { release, prerelease, developing, dist, repo }, problem) {
  const home = byClass(tree, 'home');
  const main = elements(tree).find((e) => e.tagName === 'main');
  const header = byClass(tree, 'site-header');
  const footer = byClass(tree, 'site-footer');
  const menu = byClass(tree, 'ask-menu');
  const versions = home && elements(home).find((e) => e.properties?.dataBanner === 'versions');
  if (!home || !main || !header || !footer || !menu || !versions) {
    problem('the header, the menu, the home content, its versions or the footer is missing');
    return null;
  }
  // What is in a template is not on the page until a reader asks for it.
  const kept = inside(home, (e) => e.tagName === 'template');
  const nodes = elements(home).filter((e) => !kept.has(e));
  const t = HOME[lang];
  const prefix = lang === 'ja' ? '/ja' : '';

  // The parts in their order, each named by a heading of its own
  const scenes = Object.keys(t.scenes);
  const parts = ['_top', ...scenes.map((name) => `scene-${name}`), 'ask-title'];
  const sections = nodes.filter((e) => e.tagName === 'section');
  const order = sections.map((e) => String(e.properties.ariaLabelledBy));
  if (order.join() !== parts.join()) problem(`the sections are ${order.join(', ')}, expected ${parts.join(', ')}`);
  for (const [i, section] of sections.entries()) {
    const heading = byId(section, order[i]);
    const tag = i ? 'h2' : 'h1', most = MAX_HEADING[lang][tag];
    if (heading?.tagName !== tag) problem(`#${order[i]} must name its section as its heading`);
    else if (!hasClass(heading, 'sr-only') && size(textContent(heading)) > most) problem(`the heading "${textContent(heading)}" has more than ${most} characters`);
  }
  if (!sections[0] || !elements(sections[0]).includes(versions)) problem('the versions must stand in the first act, with the title and what can be pressed');

  // The words
  const counts = {};
  const counted = inside(home, (e) => hasClass(e, 'ruby') || hasClass(e, 'ask-text')); // on their own
  const isWord = (e) => !counted.has(e);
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
  // Besides the asks no sentence, list or image: a painted layer holds the
  // pictures, and a description of each act is for screen readers only.
  const painted = inside(home, (e) => e.properties?.dataPaint !== undefined);
  const rows = inside(home, (e) => hasClass(e, 'ask'));
  const descriptions = nodes.filter((e) => e.tagName === 'p' && hasClass(e, 'sr-only'));
  const allowed = (e) => (rows.has(e) && ['ask', 'ask-text'].some((name) => hasClass(e, name))) || descriptions.includes(e) || (e.tagName === 'img' && painted.has(e) && e.properties.alt === '');
  const extra = nodes.filter((e) => ['p', 'li', 'dl', 'table', 'figcaption', 'blockquote', 'details', 'img', 'pre'].includes(e.tagName) && !allowed(e));
  if (extra.length) problem(`the home page holds ${[...new Set(extra.map((e) => `<${e.tagName}>`))].join(', ')}: it has no sentence, list or image besides the asks (site/DESIGN.md, "The words of the home page")`);
  for (const e of [...nodes, ...elements(menu), ...elements(footer)].filter((node) => node.properties?.dataPaint !== undefined)) {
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

  // The faces of the page hold its words, those of a pressed button included.
  // A character outside them would come from another face. The text of an ask
  // is in the face of the documentation.
  const chars = new Set(fs.readFileSync(path.join(SITE, 'src/home-page/fonts/chars.txt'), 'utf8'));
  const inFace = [home, menu, footer].flatMap((part) => seen(part, (e) => hasClass(e, 'ask-text')));
  const missing = new Set([...words(inFace), ...t.copy, ...t.copied, ...t.failed].filter((c) => c.trim() && !chars.has(c)));
  if (missing.size) problem(`src/home-page/fonts/chars.txt lacks ${[...missing].join(' ')}: add them and run subset.sh there`);

  // The asks, on the cover and in the menu, and what leads to them
  checkPlate(home, 'agent', lang, problem);
  checkPlate(menu, 'menu', lang, problem);
  const ids = elements(tree).map((e) => e.properties?.id).filter(Boolean), twice = ids.filter((id, i) => ids.indexOf(id) !== i);
  if (twice.length) problem(`two elements have the id ${twice.join(', ')}`);
  const others = nodes.filter((e) => e.tagName === 'button' && !e.properties.dataCopy && e.properties.type !== 'submit' && !hasClass(e, 'halt'));
  if (others.length) problem('a button that neither copies an ask nor stops the motion');
  const presses = nodes.filter((e) => e.properties?.dataAsk !== undefined);
  for (const e of presses) {
    const ask = String(e.properties.dataAsk), href = ask ? `#ask-${ask}` : '#agent', label = textContent(e).trim();
    if (e.tagName !== 'a' || e.properties.href !== href || !byId(byId(home, 'agent') ?? {}, `ask-${ask || 'title'}`)) problem(`"${label}" must lead to ${href} on the plate also without scripts, not to ${e.properties.href}`);
  }
  const pressesIn = (part) => presses.filter((e) => elements(part ?? {}).includes(e)).map((e) => e.properties.dataAsk);
  for (const name of scenes) {
    const own = pressesIn(byClass(home, `scene-${name}`));
    if (own.join() !== name || !SCENE_ASKS.includes(name)) problem(`the scene ${name} leads to the asks ${own.join(', ')}, not to its own`);
  }

  // The links. check-built-links.mjs checks that they lead somewhere.
  const inVersions = new Set(linksIn(versions));
  const want = ['#agent', ...Object.keys(t.first).map((name) => `#ask-${name}`), '#agent', ...scenes.map((name) => `#ask-${name}`)];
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
  // whose template ends with -low for a low window: they have one form. The
  // cover has its picture twice: in a tall window the second one is its lower end.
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
  expect('the menu, with its upper edge,', picturesIn(menu), ['hand full', 'hand full']);
  expect('the page of pictures', templates.filter((e) => e.properties.dataStill !== undefined).flatMap((e) => picturesIn(e)), [...still, 'hand full', 'hand full']);
  expect('the cover', templates.filter((e) => e.properties.dataLayers !== undefined).flatMap((e) => picturesIn(e)), ['base', 'face', 'strip', 'beam', 'full'].map((layer) => `hand ${layer}`));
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

  const said = [words(seen(home, () => false)), ...Object.keys(ASKS[lang]).map((id) => askText(lang, id))].join(' ');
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
  checkAsks(opt.dist, opt.repo, (message) => problems.push(`src/home-page/asks.mjs: ${message} (site/DESIGN.md, "The asks of the home page")`));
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
  console.log(`check-home: ok; first screen and page of ${counts.join('; ')}; ${Object.keys(ASKS.en).length} asks in both languages, the same on the cover and in the menu; kB of ${weights.join('; ')}; both documentation indexes link the ${indexed.length} guides, references and concepts; two guides preserve all six source snippets and their source/test links; ${guideLinks} edge-control guide links match the ledger`);
}

await main();

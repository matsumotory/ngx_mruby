// Check the static home pages, the documentation index and the edge-control
// guides ("The site" in AGENTS.md). It runs no browser, so that site.yml
// can run it before a deploy; check-home-interaction.mjs checks the same
// pages in the browsers, and check-home-film.mjs the film.
//
// - The words (site/DESIGN.md, "The words of the home page"): the number of
//   characters of the first screen and of the page, no sentence, and few
//   links. The version numbers come from the git tags and are not counted, so
//   that a release cannot fail this check. All of the words are in the face of
//   the page. The Ruby of the scenes stands word for word in a script that a
//   test runs, and on the machine of the film.
// - The asks (site/DESIGN.md, "The asks of the home page"): the same ones in
//   both languages, short enough to be read at a glance, and every page that
//   they name is in the build. Each has a card with its text, and one button
//   or one line of the list that opens it. Without scripts, a list opens the
//   cards.
// - The pictures: one of each part in the forms for every window, where the
//   scripts of the page look for them and for a page without scripts, one
//   description each for screen readers, and the engine that they were
//   rendered from. The bundles of the film fit their indexes.
// - The weight of the first screen, of each picture and of the film
//   (site/DESIGN.md, "The weight of the home page").
// - The links that the home pages used to hold: every guide, reference and
//   concept is linked from the documentation index in both languages.
//
//   node scripts/check-home.mjs [--dist DIR] [--repo DIR]
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { ASKS, LIST, OWN, READ, SCENE_ASKS, askText } from '../src/home-page/asks.mjs';
import { END, PICTURE, WINDOWS, askAt } from '../src/home-page/film/plan.js';
import { SCHEMES } from '../src/home-page/film/schemes.mjs';
import { PANELS } from '../src/home-page/panels.mjs';
import { HOME, RUBY } from '../src/home-page/text.mjs';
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

// The limits of site/DESIGN.md, "The words of the home page": characters
// without spaces and without version numbers, on a computer and on a phone.
// first: the header, the title and what can be pressed. page: that, what every
// part of the film says with its button, what stands in the ruby at the end and
// below it, and the footer. The texts on the cards have limits of their own. A
// change that needs more removes other words; it does not raise these numbers.
const BUDGET = {
  ja: { pc: { first: 65, page: 370 }, phone: { first: 60, page: 365 } },
  en: { pc: { first: 85, page: 580 }, phone: { first: 80, page: 575 } },
};
// Of the title, and of what a part of the film says in its two lines
const MAX_HEADING = { ja: { h1: 24, h2: 22 }, en: { h1: 40, h2: 40 } };
// Of an ask: a line of what one says, one of its rules, and the whole text as it
// is copied, with its spaces
const MAX_ASK = { ja: { line: 14, rule: 22, text: 180 }, en: { line: 24, rule: 50, text: 300 } };
const RULES = [3, 5];
const MAX_LINKS = 16;
const MAX_RUBY = 36; // characters of a line of Ruby, which has to be read on the machine
// The limits of site/DESIGN.md, "The weight of the home page", in bytes as
// GitHub Pages sends them
const WEIGHT = {
  first: 360_000,       // until the first screen is there: HTML, styles, scripts, faces and photographs
  large: 600_000,       // the same where the window takes the largest photograph: a laptop with two pixels for one of CSS, 3840 x 2160, or a tablet
  scripts: 28_000,      // all JavaScript for one window, with the names of the files of the film in its form
  bundle: { small: 90_000, full: 260_000, fine: 520_000 },             // one bundle of the film
  film: { small: 5_500_000, full: 15_000_000, fine: 28_000_000 },      // the whole film for a reader on a slow line, in a window with few pixels, and with many
  sharp: { '': 200_000, '-large': 360_000 },                           // one of the larger pictures at which the film rests
  signs: 160_000,       // the small pictures of all parts of the film, in one file
  pictures: 10_000_000, // src/home-page/stills/, of which a reader loads a small part
};
// The most kB of a picture, by its width in pixels, and of a part of the first
// one, which has no width in its name. Of two pictures that are as wide, the
// higher one has its own.
const STILL = {
  avif: { 800: 65, 804: 65, 960: 50, 1206: 120, 1280: 52, 1440: 82, 1536: 72, 1800: 110, 1920: 86, 2304: 131, 2880: 182, 4608: 402, part: 8, 'see-short-2880': 300 },
  // One width of each, for a browser without AVIF
  webp: { 800: 106, 804: 82, 1280: 100, 1440: 124, 2304: 130, part: 14 },
};
/** The sizes of the film, and what a browser calls its codecs */
const KINDS = ['small', 'full', 'fine'], CODECS = { av1: /^av01\./, h265: /^hvc1\./ };
/** The codecs of each form, the one that is tried first in front, and how many of the sizes they have. Nearly every phone plays H.265: the others get the small pictures. */
const FILMS = { pc: ['av1 2', 'h265 2'], phone: ['h265 3', 'av1 1'] };
/** How many of the runs of a form are there in the finest size, from the first one on. The others follow. */
const FINE_RUNS = { pc: 0, phone: 47 };
/** The larger pictures of each form at which it rests: a wide window with few pixels gets smaller ones */
const SHARP = { pc: [''], phone: [''] };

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
const inside = (tree, test) => new Set(elements(tree).filter(test).flatMap((e) => [e, ...elements(e)]));
const NOTHING = { type: 'element', tagName: '', properties: {}, children: [] };

// What a reader does not see, by the rules of home.css and ask.css: a computer
// has links that open an app, and a phone one button that sends the text to its
// own. The header of a phone has no room for the documentation.
const UNSEEN = {
  pc: (e) => e.properties?.dataShare !== undefined,
  phone: (e) => e.properties?.dataApp !== undefined || hasClass(e, 'docs-link'),
};
const isHidden = (e) => (e.properties?.hidden !== undefined && e.properties.hidden !== false)
  || ['sr-only', 'site-skip-link'].some((name) => hasClass(e, name));
const never = (e) => ['script', 'style', 'template', 'defs', 'noscript'].includes(e.tagName) || isHidden(e);
// The nodes that a reader sees, in document order
function seen(node, unseen) {
  if (node.type === 'element' && (never(node) || unseen(node))) return [];
  return [node, ...(node.children ?? []).flatMap((child) => seen(child, unseen))];
}
// Characters without spaces and without the version numbers of the tags.
const size = (text) => [...text.replace(/v\d+\.\d+\.\d+(-(alpha|beta|rc)\.\d+)?/g, '').replace(/\s/g, '')].length;
const words = (nodes) => nodes.filter((n) => n.type === 'text').map((n) => n.value).join(' ');

/** The texts of the asks, before they are on a page */
function checkAsks(dist, repo, problem) {
  const shape = (lang) => [...Object.entries(ASKS[lang]).map(([id, { lines }]) => [id, lines]), ['the own words', OWN[lang]]].map(([id, lines]) => `${id} ${lines.length}`);
  if (shape('ja').join() !== shape('en').join()) problem(`the two languages have other asks, or an ask with another number of lines: ${shape('ja').join(', ')}, and ${shape('en').join(', ')}`);
  for (const lang of ['en', 'ja']) {
    const texts = Object.entries(ASKS[lang]).map(([id, { say }]) => ({ id, say, text: askText(lang, id) }));
    texts.push({ id: 'of the reader', say: [], text: askText(lang, 'words') });
    for (const { id, say, text } of texts) {
      const tell = (message) => problem(`the ask ${id} (${lang}) ${message}`), [, page, ...rest] = text.split('\n'), rules = rest.filter((line) => line.startsWith('- ')), isOwn = !say.length;
      for (const [part, got] of [...say.map((line) => ['line', line]), ['text', text], ...rules.map((rule) => ['rule', rule.slice(2)])]) {
        const most = MAX_ASK[lang][part], count = [...got].length;
        if (count > most) tell(`has ${count} characters in its ${part}, over ${most}: "${got.split('\n')[0]}"`);
      }
      if (rules.length < RULES[0] || rules.length > RULES[1] || rest.length !== rules.length + isOwn) tell(`has ${rules.length} rules, not ${RULES.join(' to ')}, or a line that is not a rule`);
      if (rules.some((rule) => /[。.]$/.test(rule))) tell('has a rule with a full stop: a rule is one short thing');
      for (const [version] of text.matchAll(/\bv\d+\.\d+\.\d+(-[a-z]+\.\d+)?/g)) if (!repoTags(repo).includes(version)) tell(`names ${version}, which is not released`);
      // The second line is the page to read, and its URL ends the line, so that a client that links it keeps it whole.
      const url = page.startsWith(READ[lang]) ? page.slice(READ[lang].length) : '', file = url.startsWith(`${SITE_URL}/`) && path.join(dist, decodeURI(url.slice(SITE_URL.length)));
      if (!file || !fs.existsSync(file) || !fs.statSync(file).isFile()) tell(`names "${page}", which is not the address of a file of the build`);
      else if (url.includes('/ja/') !== (lang === 'ja')) tell(`names ${url}, a page in the other language`);
      if ((text.match(/https?:/g) ?? []).length !== 1) tell('names more than one page to read');
    }
  }
}

/** The words of an element, line by line, and its buttons with what they open */
const linesOf = (tree) => allOf(tree, 'phrase').map(textContent).join('|');
const opensIn = (tree) => elements(tree).filter((e) => e.tagName === 'button' && e.properties.dataOpen !== undefined).map((e) => `${e.properties.dataOpen} "${textContent(e).trim()}"`);

/** What the parts of the film say, and what their buttons hand over; and the end of the page, with what else one can ask for */
function checkParts(parts, lang, problem) {
  const t = HOME[lang], between = lang === 'ja' ? '' : ' ', names = ['see', 'enter', ...Object.keys(t.scenes), 'name', 'hand'];
  if (parts.map((e) => e.properties.dataWords).join() !== names.join()) return problem(`the parts are ${parts.map((e) => e.properties.dataWords).join(', ')}, expected ${names.join(', ')} (WORDS in film/plan.js)`);
  const says = { see: t.title, enter: t.enter, ...t.scenes, name: t.name, hand: ASKS[lang].docker.say }, most = (name) => MAX_HEADING[lang][name === 'see' ? 'h1' : 'h2'];
  const opens = { ...SCENE_ASKS, hand: 'docker' };
  for (const part of parts) {
    const name = part.properties.dataWords, tell = (message) => problem(`the part ${name} ${message}`);
    const want = [...(name === 'name' ? ['ngx_mruby'] : []), ...says[name]].join('|');
    if (linesOf(part) !== want) tell(`says "${linesOf(part)}", expected "${want}"`);
    // The second line of a scene is its answer, and comes when it has happened (film/player.js).
    const answers = allOf(part, 'answer').map(textContent), late = name === 'name' ? t.name : t.scenes[name]?.slice(1) ?? [];
    if (answers.join('|') !== late.join('|')) tell(`has the answer "${answers.join('|')}", expected "${late.join('|')}"`);
    if (size(says[name].join('')) > most(name)) tell(`says ${size(says[name].join(''))} characters, over ${most(name)}`);
    const wantButtons = [...(opens[name] ? [`${opens[name]} "${t.tryIt}"`] : []), ...(name === 'hand' ? [`others "${t.others}"`] : [])];
    if (opensIn(part).join() !== wantButtons.join()) tell(`has the buttons ${opensIn(part).join(', ') || 'none'}, expected ${wantButtons.join(', ') || 'none'} (data-open)`);
  }
  // Without scripts, a list opens the cards.
  const hand = parts.at(-1), list = elements(byClass(hand, 'ask-list') ?? NOTHING).filter((e) => e.tagName === 'button').map((e) => `${e.properties.popoverTarget} ${textContent(e).trim()}`);
  const wantList = Object.entries(ASKS[lang]).map(([name, ask]) => `card-${name} ${ask.say.join(between)}`);
  if (list.join() !== wantList.join()) problem(`#agent: without scripts it lists ${list.join(', ')}, expected ${wantList.join(', ')}`);
}

/** The cards with the texts, one for each ask and one for the own words of the reader, and the one with the list of what else one can ask for */
function checkCards(tree, lang, problem) {
  const t = HOME[lang], cards = allOf(tree, 'card'), between = lang === 'ja' ? '' : ' ';
  const want = [...Object.entries(ASKS[lang]).map(([name, { say }]) => ({ name, title: say.join(between), text: askText(lang, name) })), { name: 'words', title: t.own, text: askText(lang, 'words') }];
  if (cards.map((card) => card.properties.id).join() !== [...want.map(({ name }) => `card-${name}`), 'card-others'].join()) problem(`the cards are ${cards.map((card) => card.properties.id).join(', ')}, expected one for each ask, #card-words and #card-others`);
  // ask.js writes the text into these links (check-home-interaction.mjs).
  const APPS = [claudeLink(''), codexLink('')].join(' '), appsIn = (part) => elements(part).filter((e) => e.tagName === 'a' && !e.properties.href).map((a) => a.properties.dataApp).join(' ');
  const isDialog = (card, title) => {
    const { popover, role, ariaModal, ariaLabelledBy } = card.properties;
    return popover === 'manual' && role === 'dialog' && String(ariaModal) === 'true' && textContent(byId(card, String(ariaLabelledBy)) ?? card) === title;
  };
  for (const { name, title, text } of want) {
    const card = byId(tree, `card-${name}`), tell = (message) => problem(`#card-${name}: ${message}`);
    if (!card) continue;
    if (!isDialog(card, title)) tell(`it needs to be a dialog with the name "${title}"`);
    const field = byId(card, `text-${name}`), own = field?.properties ?? {};
    if (!field || textContent(field) !== text) tell('it does not show the text of asks.mjs');
    if (own.role !== 'textbox' || own.contentEditable !== 'plaintext-only' || String(own.ariaLabelledBy) !== `card-${name}-title`) tell('its text is not a field with a name, in which a reader can change it');
    const buttons = elements(card).filter((e) => e.tagName === 'button').map((e) => {
      const p = e.properties;
      return p.popoverTargetAction === 'hide' && p.ariaLabel === t.close ? `closes ${p.popoverTarget}` : p.dataShare !== undefined ? `sends as "${textContent(e).trim()}"` : `copies ${p.dataCopy} as "${textContent(e).trim()}"`;
    });
    const wantButtons = [`closes card-${name}`, `copies ${name} as "${t.copy}"`, `sends as "${t.share}"`];
    if (buttons.join() !== wantButtons.join()) tell(`its buttons are: ${buttons.join(', ')}; expected ${wantButtons.join(', ')}`);
    if (appsIn(card) !== APPS) tell(`its links open ${appsIn(card)}, not the two apps of page-actions.mjs`);
    const pages = linksIn(card).map((a) => `${a.properties.href} ${textContent(a)}`), url = /https:\S+/.exec(text)[0];
    if (pages.join() !== `${url} ${url}`) tell(`its page to read is ${pages.join(', ')}, not a link to ${url}`);
  }
  const others = byId(tree, 'card-others') ?? NOTHING, titles = new Map(want.map(({ name, title }) => [name, title]));
  const wantOthers = LIST.map((name) => `${name} "${titles.get(name)}"`);
  if (!isDialog(others, t.others) || opensIn(others).join() !== wantOthers.join()) problem(`#card-others: it needs to be a dialog with the name "${t.others}" that lists ${wantOthers.join(', ')}, and lists ${opensIn(others).join(', ')}`);
  const status = byId(tree, 'ask-status')?.properties ?? {};
  if (status.role !== 'status' || status.dataCopied !== t.copied || status.dataSelect !== t.select) problem('#ask-status, which tells a screen reader what has happened, does not have its words');
}

/** The example that the asks lead to has the rules that the test runs, and counts the tokens in the same way: only its keys, its first lines and its comments are its own. */
function checkExample(repo, file, problem) {
  const read = (from) => { const at = path.join(repo, from); return fs.existsSync(at) ? fs.readFileSync(at, 'utf8') : ''; };
  const own = 'examples/gateway/gateway.rb', CLIENTS = /(?:^#[^\n]*\n)+^clients = \{\n[^}]*\}\n/m;
  const [rules, wanted] = [own, file].map((from) => { const source = read(from); return source.slice(source.indexOf('# Model =>')).split(CLIENTS); });
  if (rules.length !== 2 || rules.join('') !== wanted.join('')) problem(`the rules of ${own} are not those of ${file}`);
  // The Ruby of nginx.conf that counts: in the event filter, the body reader and the log handler
  const COUNT = /^ *(mruby_(?:output_event_filter|output_body_reader|log_handler)_code) '([^']*)'([^;]*);/gm;
  const [counts, tested] = ['examples/gateway/nginx.conf', 'test/conf/conf.d/165-home-gateway.conf'].map((from) => [...read(from).matchAll(COUNT)].map(([, name, code, options]) => `${name} ${code} ${options}`.replace(/^ *#.*$/gm, '').replace(/\s+/g, ' ').trim()));
  if (counts.length !== 3 || counts.join('\n') !== tested.join('\n')) problem('examples/gateway/nginx.conf does not count the tokens as test/conf/conf.d/165-home-gateway.conf does');
}

function checkHome(tree, lang, { release, prerelease, developing, dist, repo }, problem) {
  const home = byClass(tree, 'home');
  const main = elements(tree).find((e) => e.tagName === 'main');
  const header = byClass(tree, 'home-header');
  const footer = byClass(tree, 'home-footer');
  const versions = footer && elements(footer).find((e) => e.properties?.dataBanner === 'versions');
  if (!home || !main || !header || !footer || !versions) {
    problem('the header, the home content, or the footer with the versions is missing');
    return null;
  }
  // What is in a template is not on the page until a script takes it.
  const kept = inside(home, (e) => e.tagName === 'template');
  const nodes = elements(home).filter((e) => !kept.has(e));
  const t = HOME[lang];
  const prefix = lang === 'ja' ? '/ja' : '';

  // The parts in their order. A section is named by a heading of its own; the
  // two others stand between the scenes of the film only.
  const scenes = Object.keys(t.scenes);
  const wanted = ['_top', ...scenes.map((name) => `scene-${name}`), 'agent-title'];
  const sections = nodes.filter((e) => e.tagName === 'section');
  const order = sections.map((e) => String(e.properties.ariaLabelledBy));
  if (order.join() !== wanted.join()) problem(`the sections are ${order.join(', ')}, expected ${wanted.join(', ')}`);
  for (const [i, section] of sections.entries()) if (byId(section, order[i])?.tagName !== (i ? 'h2' : 'h1')) problem(`#${order[i]} must name its section as its heading`);
  const parts = nodes.filter((e) => e.properties?.dataWords !== undefined);
  for (const part of parts) if (sections.includes(part) === hasClass(part, 'film-only')) problem(`the part ${part.properties.dataWords} needs to be a section with a heading, or one of the film only`);
  checkParts(parts, lang, problem);
  if (!String(home.properties.style).includes(`--windows: ${WINDOWS}`)) problem(`the page is as long as "${home.properties.style}", not the ${WINDOWS} windows of film/plan.js`);

  // The words
  const counts = {};
  const count = (trees, layout) => trees.filter(Boolean).flatMap((e) => seen(e, UNSEEN[layout]));
  const page = elements(main).includes(footer) ? [header, main] : [header, main, footer];
  for (const layout of ['pc', 'phone']) {
    const limit = BUDGET[lang][layout], first = count([header, sections[0]], layout), all = count(page, layout);
    const got = { first: size(words(first)), page: size(words(all)), links: all.filter((n) => n.tagName === 'a' && n.properties?.href).length };
    counts[layout] = got;
    if (got.first > limit.first) problem(`the first screen has ${got.first} characters (${layout}), over ${limit.first} (site/DESIGN.md, "The words of the home page")`);
    if (got.page > limit.page) problem(`the page has ${got.page} characters (${layout}), over ${limit.page} (site/DESIGN.md, "The words of the home page")`);
    if (got.links > MAX_LINKS) problem(`the page has ${got.links} links (${layout}), over ${MAX_LINKS} (site/DESIGN.md, "The words of the home page")`);
  }
  // No sentence, list or image: a painted layer holds the pictures, and a
  // description of each part is for screen readers only. What the parts say
  // are large lines, and what this is and what it takes stands small at the
  // end. The list is for a page without scripts.
  const painted = inside(home, (e) => e.properties?.dataPaint !== undefined);
  const descriptions = nodes.filter((e) => e.tagName === 'p' && hasClass(e, 'sr-only'));
  const listed = inside(home, (e) => hasClass(e, 'ask-list'));
  const small = inside(home, (e) => hasClass(e, 'more')), isLine = (e) => ['large', 'says', 'note'].some((name) => hasClass(e, name));
  const allowed = (e) => descriptions.includes(e) || listed.has(e) || (e.tagName === 'p' && (isLine(e) || small.has(e))) || (e.tagName === 'img' && painted.has(e) && e.properties.alt === '');
  const extra = nodes.filter((e) => ['p', 'li', 'dl', 'table', 'figcaption', 'blockquote', 'details', 'img', 'pre'].includes(e.tagName) && !allowed(e));
  if (extra.length) problem(`the home page holds ${[...new Set(extra.map((e) => `<${e.tagName}>`))].join(', ')}: it has no sentence, list or image (site/DESIGN.md, "The words of the home page")`);
  for (const e of nodes.filter((node) => node.properties?.dataPaint !== undefined)) {
    if (String(e.properties.ariaHidden) !== 'true') problem(`a painted layer (${e.properties.className}) is not hidden from screen readers`);
    if (textContent(e).trim() || elements(e).some((node) => ['a', 'button', 'input'].includes(node.tagName))) problem(`a painted layer (${e.properties.className}) holds a word or a control`);
  }

  // The Ruby of the scenes, the decision itself: a test runs it, the machine
  // of the film shows it (art/film/rig.py), and a screen reader gets it here.
  const { file, ...ruby } = RUBY, codeOf = (section) => elements(section).filter((e) => e.tagName === 'code').map(textContent);
  if (Object.keys(ruby).join() !== scenes.join()) problem(`RUBY in src/home-page/text.mjs has the scenes ${Object.keys(ruby).join(', ')}, expected ${scenes.join(', ')}`);
  for (const from of [file, 'site/art/film/rig.py']) {
    const at = path.join(repo, from), source = fs.existsSync(at) ? fs.readFileSync(at, 'utf8') : '';
    for (const line of Object.values(ruby).flat()) if (!source.includes(line)) problem(`"${line}" is not in ${from}`);
  }
  for (const [i, name] of scenes.entries()) if (codeOf(sections[i + 1] ?? NOTHING).join('\n') !== ruby[name]?.join('\n')) problem(`the scene ${name} does not have its lines of Ruby for a screen reader`);
  for (const line of Object.values(ruby).flat()) if (line.length > MAX_RUBY) problem(`"${line}" has ${line.length} characters, over the ${MAX_RUBY} that can be read on the machine`);
  checkExample(repo, file, problem);

  // The face of the page holds its words, those of the cards included. A
  // character outside it would come from another face.
  const chars = new Set(fs.readFileSync(path.join(SITE, 'src/home-page/fonts/chars.txt'), 'utf8'));
  const shown = (node) => (node.type === 'text' ? node.value : ['script', 'style', 'template'].includes(node.tagName) || isHidden(node) ? '' : (node.children ?? []).map(shown).join(''));
  const said = [...page, ...allOf(tree, 'card')].map(shown).join('') + t.copied;
  const missing = new Set([...said].filter((c) => c.trim() && !chars.has(c)));
  if (missing.size) problem(`src/home-page/fonts/chars.txt lacks ${[...missing].join(' ')}: add them and run make.sh there`);

  // What one can press, and nothing else: the button that lets the page run,
  // those that open the card of an ask, the one of the list, and the two round
  // ones
  checkCards(tree, lang, problem);
  const ids = elements(tree).map((e) => e.properties?.id).filter(Boolean), twice = ids.filter((id, i) => ids.indexOf(id) !== i);
  if (twice.length) problem(`two elements have the id ${twice.join(', ')}`);
  const DOES = { dataRun: 'runs', dataTop: 'goes back', dataOpen: 'opens' };
  const pressed = nodes.filter((e) => e.tagName === 'button' && !listed.has(e)).map((e) => {
    const does = Object.keys(DOES).find((key) => e.properties[key] !== undefined);
    return `${DOES[does] ?? 'does something'} "${textContent(e).trim() || e.properties.ariaLabel}"`;
  });
  const wantPressed = [`runs "${t.watch}"`, ...[...Object.keys(SCENE_ASKS), 'hand'].map(() => `opens "${t.tryIt}"`), `opens "${t.others}"`, `runs "${t.watch}"`, `goes back "${t.top}"`];
  if (pressed.join() !== wantPressed.join()) problem(`the buttons are: ${pressed.join(', ')}; expected ${wantPressed.join(', ')}`);
  const round = nodes.find((e) => hasClass(e, 'round') && e.properties.dataRun !== undefined)?.properties ?? {};
  if ([round.dataIdle, round.dataPlay, round.dataEnd].join() !== [t.watch, t.pause, t.replay].join()) problem('the round button does not know its three names');
  const offer = byClass(header, 'pill') ?? NOTHING;
  if (offer.tagName !== 'a' || offer.properties.href !== '#agent' || offer.properties.dataOpen !== askAt(0) || textContent(offer).trim() !== t.pill) problem(`the button of the header needs to open the ask ${askAt(0)} at first, and to lead to #agent without scripts`);

  // The links. check-built-links.mjs checks that they lead somewhere, and
  // check-project-badges.mjs those of the footer.
  const hrefs = linksIn(home).map((a) => String(a.properties.href));
  if (hrefs.join() !== GITHUB_URL) problem(`the page has links to ${hrefs.join(', ') || 'nothing'}: the one to the source is at its end, and the other ways out are in the header and at the foot`);
  const named = linksIn(versions).map((a) => `${textContent(a)} ${a.properties.href}`);
  const wantVersions = [
    ...(developing && prerelease ? [`${prerelease} ${GITHUB_URL}/releases/tag/${prerelease}`] : []),
    `${release} ${developing ? `/v2${prefix}/` : `${GITHUB_URL}/releases/tag/${release}`}`,
  ];
  // docs/releases/README.md, "The GitHub release", reads the attributes.
  const attributes = linksIn(versions).map((a) => String(a.properties.dataPrerelease ?? a.properties.dataRelease));
  if (attributes.join() !== [developing && prerelease, release].filter(Boolean).join()) problem(`the versions have data-prerelease and data-release ${attributes.join(', ')}`);
  if (named.join() !== wantVersions.join()) problem(`the page names ${named.join(', ')}, expected ${wantVersions.join(', ')} from the git tags`);

  // What one tries is in development until v3.0.0 exists.
  if (textContent(byClass(home, 'more') ?? NOTHING).includes(t.notes.version) !== developing) problem(`the end of the page ${developing ? 'does not say' : 'still says'} that v3 is in development`);

  // The pictures: for each part one with a tall and a wide form, whose files
  // have the same name but for the form. head.js takes the ones whose template
  // ends with -low for a low window: they have one form.
  const pictureOf = (picture, isLow) => {
    const names = new Set(), forms = new Set(), sources = elements(picture).filter((e) => e.properties?.srcSet || e.properties?.src);
    for (const item of sources.flatMap((e) => String(e.properties.srcSet ?? e.properties.src).split(','))) {
      const href = item.trim().split(' ')[0], at = path.join(dist, href);
      const [, kind, form, name, width = 'part', type] = /\/([a-z]+\d?)-(phone|short|pc)(?:-([a-z]+(?:-[ab])?))?(?:-(\d{3,}))?\.[^/]*\.(avif|webp)$/.exec(href) ?? [];
      names.add(name ? `${kind} ${name}` : kind);
      forms.add(form);
      const kilobytes = fs.existsSync(at) ? length(at) / 1000 : Infinity, most = STILL[type]?.[`${kind}-${form}-${width}`] ?? STILL[type]?.[width];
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
  const [firstScheme, ...schemes] = SCHEMES, panels = Object.values(PANELS).flatMap((one) => Object.keys(one)).map((name) => `panel ${name}`);
  const templates = elements(main).filter((e) => e.tagName === 'template');
  expect('the page without scripts', nodes.filter((e) => e.tagName === 'picture').map((e) => pictureOf(e)), [`see ${firstScheme}`, ...panels]);
  expect('the page of parts', templates.filter((e) => e.properties.dataStill !== undefined).flatMap((e) => picturesIn(e)), panels);
  const waiting = new Map(templates.filter((e) => e.properties.dataPicture).map((e) => [String(e.properties.dataPicture), e]));
  for (const [name, want] of [
    ['lights', ['gem1']],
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

  const everything = [said, t.engine, t.description, ...Object.values(t.shows)].join(' ');
  const figure = PERFORMANCE.exec(everything);
  if (figure) problem(`a performance figure: "${everything.slice(Math.max(0, figure.index - 40), figure.index + 40).replace(/\s+/g, ' ')}" (site/DESIGN.md, "The words of the home page")`);
  return { ...counts, said };
}

// ---- What the page loads ----
const zipped = (file) => zlib.gzipSync(fs.readFileSync(file), { level: 9 }).length, length = (file) => fs.statSync(file).size;
/** The bytes of a page, for the limits of WEIGHT, for the reader who loads the most */
function weigh(html, dist) {
  const source = fs.readFileSync(html, 'utf8'), file = (href) => path.join(dist, href.split(/[?#]/)[0]);
  // The page has the text of its styles and the addresses of the film (settle-home.mjs), so that nothing waits for another file.
  const sheets = [...source.matchAll(/<style data-from="([^"]+)">/g)].map(([, from]) => file(from)), modules = JSON.parse(/\bconst MODULES=(\{[^}]*\})/.exec(source)?.[1] ?? '{}');
  const scripts = new Set(), later = new Set(), waiting = [];
  const follow = (at, into) => {
    if (scripts.has(at) || later.has(at)) return;
    into.add(at);
    const code = fs.readFileSync(at, 'utf8');
    for (const [, next] of code.matchAll(/(?:from|import)\s*["'](\.[^"']+\.js)["']/g)) follow(path.join(path.dirname(at), next), into);
    for (const [, next] of code.matchAll(/import\([`"'](\.[^`"']+\.js)[`"']/g)) waiting.push(path.join(path.dirname(at), next));
  };
  for (const [, href] of source.matchAll(/<script\b[^>]*type="module"[^>]*src="([^"]+)"/g)) follow(file(href), scripts);
  while (waiting.length) follow(waiting.shift(), later); // the film
  for (const at of later) if (/\/gauge\.[^/]*$/.test(at)) later.delete(at); // for who asks for it with the address (gauge.js)
  // What the styles take from the folder of the page: the two weights of the
  // face, for a system without Hiragino Sans, and the samples of the paints
  const css = sheets.map((sheet) => fs.readFileSync(sheet, 'utf8')).join('\n');
  const own = new Set([...css.matchAll(/url\(["']?([^"')]*\/(?:ngx-sans-\d+\.[^"')]*\.woff2|samples\.[^"')]*\.avif))/g)].map((m) => path.join(dist, '_astro', path.basename(m[1]))));
  // The photograph and the glow of its ruby, in the form and the width that weigh the most
  const photographs = { first: { wide: 0, tall: 0, low: 0 }, large: { wide: 0, tall: 0, low: 0 } }, isLarge = (href) => /-pc-[a-z]+-4608\.|-short-[a-z]+-2880\./.test(href);
  for (const template of elements(readHtml(html)).filter((e) => new RegExp(`^(see-${SCHEMES[0]}|lights)(-low)?$`).test(e.properties?.dataPicture))) {
    const isLow = String(template.properties.dataPicture).endsWith('-low');
    for (const { properties } of elements(template).filter((e) => e.tagName === 'source' && e.properties.type === 'image/avif')) {
      const form = isLow ? 'low' : properties.media ? 'tall' : 'wide', all = String(properties.srcSet).split(',').map((item) => item.trim().split(' ')[0]);
      for (const [size, own] of [['first', all.filter((href) => !isLarge(href))], ['large', all]]) photographs[size][form] += Math.max(...own.map((href) => length(path.join(dist, href))));
    }
  }
  const bytes = (files, measure) => [...files].reduce((sum, at) => sum + measure(at), 0);
  // The names of the files of the film are there for each form, and a window loads those of its own.
  const names = [...later].filter((at) => /\/files-(pc|phone)\.[^/]*$/.test(at)), others = [...later].filter((at) => !names.includes(at));
  const all = zipped(html) + bytes(scripts, zipped) + bytes(own, length); // The styles are in the HTML.
  return {
    first: all + Math.max(...Object.values(photographs.first)),
    large: all + Math.max(...Object.values(photographs.large)),
    scripts: bytes([...scripts, ...others], zipped) + Math.max(0, ...names.map(zipped)),
    isComplete: own.size === 3 && Object.values(photographs.first).every(Boolean) && others.length > 0 && names.length === 2,
    waits: [
      ...(!sheets.length || /<link\b(?![^>]*media="print")[^>]*rel="stylesheet"/.test(source) ? ['the first paint for a stylesheet'] : []),
      ...['pc', 'phone'].filter((form) => {
        const wanted = [...others, ...names.filter((at) => at.includes(`/files-${form}.`))], given = (modules[form] ?? []).map(file).filter((at) => !scripts.has(at));
        return wanted.sort().join() !== given.sort().join();
      }).map((form) => `a script of the film for ${form} for another one`),
    ],
  };
}

/** The types of the parts of an H.265 description (hvcC, ISO/IEC 14496-15): the notes of the program that made it have the types 39 and 40. */
function typesIn(description) {
  const config = Buffer.from(description, 'base64'), types = [];
  let at = 23;
  for (let arrays = config[22]; arrays > 0; arrays--) {
    types.push(config[at] & 63);
    let units = config.readUInt16BE(at + 1);
    for (at += 3; units > 0; units--) at += 2 + config.readUInt16BE(at);
  }
  return types;
}
/** The bundles of the film in its sizes, and what the index of each form says of them. Gives what a reader loads. */
function checkFilm(dist, problem) {
  const folder = path.join(SITE, 'src/home-page/film'), files = (name) => (fs.existsSync(path.join(folder, name)) ? fs.readdirSync(path.join(folder, name)) : []);
  const reel = files('reel'), sharp = files('rests'), wanted = new Set(), rests = new Set(), weights = [];
  const restsAt = /^RESTS = \[([^\]]*)\]/m.exec(fs.readFileSync(path.join(SITE, 'art/film/times.py'), 'utf8'))[1].split(',').filter((time) => time.trim()).map(Number);
  for (const [form, { shape }] of Object.entries(PICTURE)) {
    const tell = (message) => problem(`reel/${form}: ${message}`);
    // The places at which the film rests, with a larger picture each
    const loads = SHARP[form].map((kind) => {
      const own = restsAt.map((time) => `${form}-${String(Math.round(time * 100)).padStart(5, '0')}${kind}.avif`), missing = own.filter((name) => !sharp.includes(name));
      for (const name of own) rests.add(name);
      if (missing.length) problem(`rests/ lacks ${missing.length} of the ${own.length} pictures of ${form} at which the film rests: ${missing.slice(0, 3).join(', ')}`);
      const still = own.filter((name) => sharp.includes(name)).map((name) => length(path.join(folder, 'rests', name))), most = Math.max(0, ...still);
      if (most > WEIGHT.sharp[kind]) problem(`rests/ has a picture of ${most} bytes for ${form}, over ${WEIGHT.sharp[kind]} (site/DESIGN.md, "The weight of the home page")`);
      return still.reduce((sum, one) => sum + one, 0);
    });

    // The small pictures that stand for the parts of the way
    const signs = path.join(folder, 'signs', `${form}.avif`), weight = fs.existsSync(signs) ? length(signs) : Infinity;
    if (weight > WEIGHT.signs) problem(`signs/${form}.avif has ${weight} bytes, over ${WEIGHT.signs}, or is missing (site/DESIGN.md, "The weight of the home page")`);
    if (!reel.includes(`${form}.json`)) {
      tell('the film is missing in this form');
      continue;
    }
    wanted.add(`${form}.json`);
    const { times, runs, moves, codecs } = JSON.parse(fs.readFileSync(path.join(folder, 'reel', `${form}.json`), 'utf8'));
    const rises = (list) => list[0] === 0 && list.every((value, i) => !i || value > list[i - 1]);
    if (!rises(times) || !(times.at(-1) > END)) tell(`its times go to ${times.at(-1)}: they do not rise from 0 to the end of the way, ${END}, and on to the answer of the ruby`);
    if (!rises(runs) || runs.at(-1) >= times.length) tell('its runs do not follow each other');
    if (moves?.length !== times.length - 1 || moves.some((move) => move.length !== 8 || !move.every(Number.isInteger))) tell(`it does not have for each picture how it lies over the next one (art/film/moves.py)`);
    const there = Object.entries(codecs).map(([codec, kinds]) => `${codec} ${kinds.length}`);
    if (there.join() !== FILMS[form].join()) tell(`its codecs and their sizes are ${there.join(' and ')}, expected ${FILMS[form].join(' and ')}: a browser that cannot play the first one takes the second`);
    for (const [codec, kinds] of Object.entries(codecs)) {
      const totals = KINDS.slice(0, kinds.length).map((kind, k) => {
        const name = `${form}-${codec}-${kind}`, { width, height, sizes, description, ...about } = kinds[k], say = (message) => problem(`reel/${name}: ${message}`);
        if (!CODECS[codec]?.test(about.codec) || width / height !== shape) say(`it is ${about.codec} in ${width}x${height}`);
        // The finest size has some of the runs, each with all of its pictures.
        const has = runs.map((first, i) => sizes.slice(first, runs[i + 1])).map((run) => (run.every((one) => one > 0) ? 1 : run.some((one) => one !== 0) ? NaN : 0));
        const wants = runs.map((_, i) => (kind !== 'fine' || i < FINE_RUNS[form] ? 1 : 0));
        if (sizes.length !== times.length || has.join() !== wants.join()) say(`it has ${sizes.length} pictures for ${times.length} times, in the runs ${has.flatMap((one, i) => (one ? [i] : [])).join(', ')}`);
        if (description && typesIn(description).some((type) => type === 39 || type === 40)) say('its description has the notes of the program that made it, which no browser needs (art/film/pack.mjs)');
        return runs.reduce((total, first, i) => {
          const bundle = `${name}-${String(i).padStart(2, '0')}.bin`, bytes = reel.includes(bundle) ? length(path.join(folder, 'reel', bundle)) : 0;
          if (kind === 'fine' && i >= FINE_RUNS[form]) return total;
          wanted.add(bundle);
          if (sizes.slice(first, runs[i + 1]).reduce((sum, one) => sum + one, 0) !== bytes) say(`${bundle} has ${bytes} bytes, not those of its pictures`);
          if (bytes > WEIGHT.bundle[kind]) say(`${bundle} weighs ${bytes} bytes, over ${WEIGHT.bundle[kind]} (site/DESIGN.md, "The weight of the home page")`);
          return total + bytes;
        }, 0);
      });
      const [small, full] = totals;
      if (kinds.length > 1 && (!(kinds[0].width < kinds[1].width) || small > full / 2)) tell(`the small pictures in ${codec} weigh ${small} bytes, more than half of the ${full} of the full ones`);
      for (const [k, total] of totals.entries()) if (total > WEIGHT.film[KINDS[k]]) tell(`the whole film in ${codec} weighs ${total} bytes, ${KINDS[k]}, over ${WEIGHT.film[KINDS[k]]} (site/DESIGN.md, "The weight of the home page")`);
      weights.push(`${form} in ${codec} ${totals.map((total) => (total / 1e6).toFixed(1)).join(' or ')} MB`);
    }
    weights.push(`and up to ${loads.map((bytes) => (bytes / 1e6).toFixed(1)).join(' or ')} MB where it rests`);
  }
  const left = [...reel.filter((name) => !wanted.has(name) && !['source.json', '.list.json'].includes(name)).map((name) => `reel/${name}`), ...sharp.filter((name) => !rests.has(name)).map((name) => `rests/${name}`)];
  if (left.length) problem(`nothing shows ${left.slice(0, 5).join(', ')}${left.length > 5 ? ` and ${left.length - 5} more` : ''}`);
  const built = fs.readdirSync(path.join(dist, '_astro')).filter((name) => /^(pc|phone)(-(av1|h265)-(small|full|fine)-\d+)?\.[^.]*\.?(json|bin)$/.test(name));
  if (built.length !== wanted.size) problem(`reel/: the build has ${built.length} files of the film, not ${wanted.size}`);
  return weights;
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
  const pictures = fs.readdirSync(stills).reduce((sum, name) => sum + length(path.join(stills, name)), 0);
  if (pictures > WEIGHT.pictures) problems.push(`the pictures of src/home-page/stills/ weigh ${pictures} bytes, over ${WEIGHT.pictures} (site/DESIGN.md, "The weight of the home page")`);
  const film = checkFilm(opt.dist, (message) => problems.push(`src/home-page/film/${message}`));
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
    const { isComplete, waits, ...weight } = weigh(html, opt.dist);
    for (const what of waits) problems.push(`${where}: a wait, ${what} (scripts/settle-home.mjs; site/DESIGN.md, "The weight of the home page")`);
    if (!isComplete) problems.push(`${where}: a part of the first screen, or the scripts of the film, was not weighed`);
    for (const [part, bytes] of Object.entries(weight)) if (bytes > WEIGHT[part]) problems.push(`${where}: ${part} weighs ${bytes} bytes, over ${WEIGHT[part]} (site/DESIGN.md, "The weight of the home page")`);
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
  // The pictures show the engine of its model.
  const { engine: rendered } = JSON.parse(fs.readFileSync(path.join(SITE, 'src/home-page/stills/source.json'), 'utf8')), engine = await engineMark();
  if (!isSameEngine(rendered, engine)) problems.push(`the pictures of src/home-page/stills/ show another engine (source.json: ${JSON.stringify(rendered)}, art/engine/model/: ${JSON.stringify(engine)}): render them again`);

  for (const p of problems) console.log(p);
  if (problems.length) {
    console.log(`check-home: ${problems.length} problem(s); ${HOME_PAGES.length} home pages`);
    process.exit(1);
  }
  console.log(`check-home: ok; first screen and page of ${counts.join('; ')}; ${Object.keys(ASKS.en).length} asks in both languages, each on a card with a button that opens it; kB of ${weights.join('; ')}; the film as ${film.join(', ')}; both documentation indexes link the ${indexed.length} guides, references and concepts; two guides preserve all six source snippets and their source/test links; ${guideLinks} edge-control guide links match the ledger`);
}

await main();

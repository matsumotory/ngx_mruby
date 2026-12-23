// Check the static home pages, the documentation index and the edge-control
// guides ("The site" in AGENTS.md). It runs no browser, so that site.yml
// can run it before a deploy; check-home-interaction.mjs checks the same
// pages in the browsers.
//
// - The words (site/DESIGN.md, "The words of the home page"): the number of
//   characters of the first screen and of the page, no sentence besides the
//   prompt, and at most 20 links. The version numbers come from the git tags
//   and are not counted, so that a release cannot fail this check.
// - The prompt, the same in both places, and the command, the one of the
//   guide, whose commands the examples workflow runs.
// - The pictures: a wide and a tall one of each with the same names, a
//   description for screen readers, and no element that moves or loads
//   outside the rules.
// - The links that the home pages used to hold: every guide, reference and
//   concept is linked from the documentation index in both languages.
//
//   node scripts/check-home.mjs [--dist DIR] [--repo DIR]
import fs from 'node:fs';
import path from 'node:path';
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
// first: the header, the band of versions, the title, the buttons and the
// names in the first picture. A change that needs more removes other words;
// it does not raise these numbers.
const BUDGET = {
  ja: { pc: { first: 105, page: 505 }, phone: { first: 92, page: 495 } },
  en: { pc: { first: 130, page: 650 }, phone: { first: 120, page: 640 } },
};
const MAX_LINKS = 20;
const MAX_NAMES = 7;
const MAX_HEADING = { ja: 18, en: 25 };
const COMMAND = 'git clone --branch next https://github.com/matsumotory/ngx_mruby.git && cd ngx_mruby/examples/agent-proxy && docker compose up --build --wait';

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

// What a reader of one layout does not see, by the rules of home.css and
// site.css: the drawing of the other layout, and the links that the header
// of a phone moves into its menu. In neither: the menu, the search dialog,
// and the link that takes the place of the first button without JavaScript.
const UNSEEN = {
  pc: (e) => hasClass(e, 'tall'),
  phone: (e) => hasClass(e, 'wide') || (hasClass(e, 'header-link') && !hasClass(e, 'docs-link')),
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

function checkHome(tree, lang, { release, prerelease, developing, dist, repo }, problem) {
  const home = byClass(tree, 'home');
  const main = elements(tree).find((e) => e.tagName === 'main');
  const header = byClass(tree, 'site-header');
  const footer = byClass(tree, 'site-footer');
  const band = elements(tree).find((e) => e.properties?.dataBanner === 'versions');
  if (!home || !main || !header || !footer || !band) {
    problem('the header, the band of versions, the home content or the footer is missing');
    return null;
  }
  const nodes = elements(home);
  const prefix = lang === 'ja' ? '/ja' : '';

  // The parts in their order, each named by a heading of its own
  const parts = ['_top', 'scene-route', 'scene-budget', 'scene-tools', 'agent-title', 'docker-title'];
  const sections = home.children.filter((e) => e.tagName === 'section');
  const order = sections.map((e) => String(e.properties.ariaLabelledBy));
  if (order.join() !== parts.join()) problem(`the sections are ${order.join(', ')}, expected ${parts.join(', ')}`);
  for (const [i, section] of sections.entries()) {
    const heading = byId(section, order[i]);
    if (heading?.tagName !== (i ? 'h2' : 'h1')) problem(`#${order[i]} must name its section as its heading`);
    else if (!hasClass(heading, 'sr-only') && size(textContent(heading)) > MAX_HEADING[lang]) problem(`the heading "${textContent(heading)}" has more than ${MAX_HEADING[lang]} characters`);
  }

  // The words
  const counts = {};
  for (const [layout, limit] of Object.entries(BUDGET[lang])) {
    const first = [header, band, sections[0]].filter(Boolean).flatMap((e) => seen(e, UNSEEN[layout]));
    const page = [header, main, footer].flatMap((e) => seen(e, UNSEEN[layout]));
    const count = { first: size(words(first)), page: size(words(page)), links: page.filter((n) => n.tagName === 'a' && n.properties?.href).length };
    counts[layout] = count;
    if (count.first > limit.first) problem(`the first screen has ${count.first} characters (${layout}), over ${limit.first} (site/DESIGN.md, "The words of the home page")`);
    if (count.page > limit.page) problem(`the page has ${count.page} characters (${layout}), over ${limit.page} (site/DESIGN.md, "The words of the home page")`);
    if (count.links > MAX_LINKS) problem(`the page has ${count.links} links (${layout}), over ${MAX_LINKS} (site/DESIGN.md, "The words of the home page")`);
  }
  const shown = byId(home, 'home-shown');
  const prompt = byId(home, 'home-prompt');
  const extra = nodes.filter((e) => ['p', 'li', 'dl', 'table', 'figcaption', 'blockquote', 'details', 'img', 'pre'].includes(e.tagName) && e !== shown && e !== prompt);
  if (extra.length) problem(`the home page holds ${[...new Set(extra.map((e) => `<${e.tagName}>`))].join(', ')}: it has no sentence, list or image besides the prompt (site/DESIGN.md, "The words of the home page")`);

  // The prompt
  const text = prompt ? textContent(prompt) : '';
  if (!text || !shown || textContent(shown) !== text) problem('the prompt over the page and the prompt in the box must be the same text');
  const index = `${SITE_URL}${prefix}/llms.txt`;
  const urls = text.match(/https:\/\/\S+/g) ?? [];
  if (urls.join() !== index) problem(`the prompt must name ${index}, followed by a space, and no other URL; it names ${urls.join(' ') || 'none'}`);
  if (!fs.existsSync(path.join(dist, prefix, 'llms.txt'))) problem(`the prompt names ${index}, which the build does not have`);
  const buttons = nodes.filter((e) => e.tagName === 'button');
  const targets = buttons.map((e) => String(e.properties.dataCopy));
  if (targets.join() !== 'home-prompt,home-prompt,home-command') problem(`the copy buttons copy ${targets.join(', ')}, expected the prompt twice and the command`);
  const labels = buttons.slice(0, 2).map((e) => textContent(e).trim());
  if (!labels[0] || labels[0] !== labels[1]) problem(`the two buttons of the prompt say "${labels.join('" and "')}", not the same`);
  const fallback = byClass(home, 'copy-link');
  if (fallback?.properties.href !== '#agent' || textContent(fallback).trim() !== labels[0]) problem('a link to #agent with the label of the first button must take its place without JavaScript');

  // The command, in the words of the guide
  const command = byId(home, 'home-command');
  if (!command || textContent(command) !== COMMAND) problem(`the command is "${command ? textContent(command) : ''}", not "${COMMAND}"`);
  const guide = fs.readFileSync(path.join(repo, lang === 'ja' ? 'docs/ja/guides/agent-proxy.md' : 'docs/guides/agent-proxy.md'), 'utf8');
  if (!guide.includes(COMMAND.split(' && ').join('\n'))) problem('the command differs from the commands of the model API proxy guide');

  // The links
  const want = [
    '#agent', '#docker', ...(lang === 'ja' ? ['1-モデル名で転送先を選ぶ', '3-使用量をキーに加算する'] : ['1-route-by-model-name', '3-charge-usage-to-the-key']).map((id) => `${prefix}/guides/proxy-examples/#${id}`), `${prefix}/guides/mcp-tool-authorization/`,
    `${prefix}/guides/agent-proxy/#${lang === 'ja' ? 'リクエストを送る' : 'send-a-request'}`,
  ];
  const hrefs = linksIn(home).map((a) => String(a.properties.href));
  if (hrefs.join(' ') !== want.join(' ')) problem(`the links are ${hrefs.join(' ')}, expected ${want.join(' ')}`);
  const versions = linksIn(band).map((a) => `${textContent(a)} ${a.properties.href}`);
  const wantVersions = [
    ...(prerelease ? [`${prerelease} ${GITHUB_URL}/releases/tag/${prerelease}`] : []),
    `${release} ${developing ? `/v2${prefix}/` : `${GITHUB_URL}/releases/tag/${release}`}`,
  ];
  // docs/releases/README.md, "The GitHub release", reads the attributes.
  const attributes = linksIn(band).map((a) => String(a.properties.dataPrerelease ?? a.properties.dataRelease));
  if (attributes.join() !== [prerelease, release].filter(Boolean).join()) problem(`the band has data-prerelease and data-release ${attributes.join(', ')}`);
  if (versions.join() !== wantVersions.join()) problem(`the band names ${versions.join(', ')}, expected ${wantVersions.join(', ')} from the git tags`);

  // The pictures
  const art = nodes.filter((e) => e.tagName === 'svg' && hasClass(e, 'art'));
  const names = (svg) => [...new Set(elements(svg).filter((e) => e.tagName === 'text').map(textContent))].sort();
  if (art.length !== 10) problem(`${art.length} drawings, expected a wide and a tall one of the first picture, of the three scenes and of the lines above the prompt`);
  for (let i = 0; i + 1 < art.length; i += 2) {
    const pair = [art[i], art[i + 1]];
    const which = `picture ${i / 2 + 1}`;
    if (!hasClass(pair[0], 'wide') || !hasClass(pair[1], 'tall')) {
      problem(`${which} is not a wide drawing followed by a tall one`);
      continue;
    }
    if (hasClass(pair[0], 'gather')) {
      if (pair.some((e) => String(e.properties.ariaHidden) !== 'true' || names(e).length)) problem('the lines above the prompt must be hidden from screen readers and hold no word');
      continue;
    }
    const [wide, tall] = pair.map((e) => String(e.properties.ariaLabel ?? '').trim());
    if (pair.some((e) => e.properties.role !== 'img') || !wide || wide !== tall) problem(`${which} needs role="img" and the same aria-label on both drawings`);
    if (names(pair[0]).join() !== names(pair[1]).join()) problem(`the drawings of ${which} hold different names: ${names(pair[0]).join(' ')} and ${names(pair[1]).join(' ')}`);
    if (names(pair[0]).length > MAX_NAMES) problem(`${which} holds ${names(pair[0]).length} names, over ${MAX_NAMES}`);
  }
  // SMIL would run outside the rules of motion, and an image would load.
  for (const e of art.flatMap((svg) => elements(svg))) if (/^(animate|animatemotion|animatetransform|set|image|foreignobject|filter)$/i.test(e.tagName)) problem(`a picture holds <${e.tagName}> (site/DESIGN.md, "The pictures of the home page")`);

  const said = words(seen(home, () => false));
  const figure = PERFORMANCE.exec(said);
  if (figure) problem(`a performance figure: "${said.slice(Math.max(0, figure.index - 40), figure.index + 40).replace(/\s+/g, ' ')}" (site/DESIGN.md, "The words of the home page")`);
  return counts;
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

function main() {
  const opt = args();
  const problems = [];
  let guideLinks = 0;
  const release = latestReleaseTag(opt.repo);
  const prerelease = latestPrereleaseTag(opt.repo);
  const developing = !repoTags(opt.repo).includes('v3.0.0');
  // The pages that the documentation index has to link: every guide,
  // reference and concept.
  const indexed = JSON.parse(fs.readFileSync(path.join(SITE, 'generated/pages.json'), 'utf8'))
    .filter((page) => page.lang === 'en' && /^(guides|reference|concepts)\//.test(page.route)).map((page) => `/${page.route}/`);
  const counts = [];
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
  for (const p of problems) console.log(p);
  if (problems.length) {
    console.log(`check-home: ${problems.length} problem(s); ${HOME_PAGES.length} home pages`);
    process.exit(1);
  }
  console.log(`check-home: ok; first screen and page of ${counts.join('; ')}; both documentation indexes link the ${indexed.length} guides, references and concepts; two guides preserve all six source snippets and their source/test links; ${guideLinks} edge-control guide links match the ledger`);
}

main();

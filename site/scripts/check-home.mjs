// Check the static home pages and the two edge-control guides
// ("The site" in AGENTS.md). The home page introduces ngx_mruby,
// then gives current capabilities, a short quick start and grouped docs.
// The linked guide preserves each nginx/Ruby example from its source.
//
//   node scripts/check-home.mjs [--dist DIR] [--repo DIR]
import fs from 'node:fs';
import path from 'node:path';
import { elements, hasClass, readHtml, textContent, visibleText } from './lib/html.mjs';
import { GITHUB_URL, HOME_PAGES } from './lib/site.mjs';
import { latestPrereleaseTag, latestReleaseTag } from './lib/release-state.mjs';
import { examples } from '../src/lib/home-examples.mjs';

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

const SECTION_IDS = ['capabilities-title', 'install-title', 'docs-title'];
const linksIn = (tree) => elements(tree).filter((e) => e.tagName === 'a' && e.properties?.href);
const byClass = (tree, name) => elements(tree).find((e) => hasClass(e, name));
const byId = (tree, id) => elements(tree).find((e) => e.properties?.id === id);

function checkHome(tree, lang, release, prerelease, problem) {
  const home = byClass(tree, 'home-v3');
  if (!home) {
    problem('the home content is missing');
    return;
  }
  const nodes = elements(home);
  const docIndex = lang === 'ja' ? '/ja/docs/' : '/docs/';
  const v2Index = lang === 'ja' ? '/v2/ja/' : '/v2/';
  const sections = home.children.filter((e) => e.tagName === 'section' && String(e.properties?.ariaLabelledBy) !== '_top');
  const order = sections.map((e) => String(e.properties.ariaLabelledBy));
  if (order.join() !== SECTION_IDS.join()) problem(`section order is ${order.join(', ')}, expected ${SECTION_IDS.join(', ')}`);
  const section = (id) => sections.find((e) => String(e.properties.ariaLabelledBy) === id) ?? {};
  for (const id of SECTION_IDS) {
    if (byId(section(id), id)?.tagName !== 'h2') problem(`#${id} must name its section`);
  }
  const hero = nodes.find((e) => hasClass(e, 'v3-intro')) ?? {};
  const heroLinks = linksIn(hero);
  for (const href of [docIndex, v2Index]) {
    const link = heroLinks.find((e) => hasClass(e, 'release-docs') && e.properties.href === href);
    if (!link || !link.properties.ariaLabel?.includes(textContent(link).trim())) {
      problem(`the release link for ${href} must include its visible text in its accessible name`);
    }
  }
  for (const href of ['#install-title', docIndex]) {
    if (!heroLinks.some((a) => a.properties.href === href)) problem(`the hero has no action for ${href}`);
  }
  if (codeBlockTexts(hero).length) problem('the hero includes code before the install section');
  if (nodes.some((e) => e.properties?.dataModel || ['hero-trace', 'trace-legend', 'trace-input', 'trace-result', 'route-controls', 'v3-flow', 'v3-integration'].some((name) => hasClass(e, name)))) {
    problem('the home content includes an obsolete trace or interactive route example');
  }

  const install = section('install-title');
  const commands = codeBlockTexts(install);
  const quickStart = 'git clone --branch next https://github.com/matsumotory/ngx_mruby.git\ncd ngx_mruby/examples/agent-proxy\ndocker compose up --build --wait';
  if (commands.length !== 1 || commands[0] !== quickStart) problem('the quick start must contain the three complete commands for the development proxy');
  if (codeBlockTexts(home).length !== 1) problem('the home page must have one quick-start block; detailed configuration belongs in its guide');
  const prefix = lang === 'ja' ? '/ja' : '';
  for (const [area, hrefs] of [
    ['capability-guides', ['/guides/proxy-examples/', '/guides/agent-proxy/']],
    ['quickstart-links', ['/guides/agent-proxy/#' + (lang === 'ja' ? 'リクエストを送る' : 'send-a-request'), '/guides/install/']],
  ]) {
    const nav = byClass(home, area);
    if (nav?.tagName !== 'nav' || !nav.properties.ariaLabel) problem(`${area} needs a named navigation region`);
    for (const href of hrefs) if (!linksIn(nav ?? {}).some(a => a.properties.href === prefix + href)) problem(`${area}: missing ${prefix + href}`);
  }
  const groups = byClass(section('docs-title'), 'documentation-groups');
  const categories = groups?.children.filter(e => e.tagName === 'div') ?? [];
  const destinations = [
    ['/start/', '/guides/install/', '/guides/agent-proxy/', '/guides/proxy-examples/'],
    ['/reference/directives/', '/reference/ruby/', '/releases/'],
    ['/guides/access-log/', '/guides/observability/', '/guides/subrequest/', '/guides/upstream-headers/', '/guides/body-reader/', '/guides/pattern-matching/'],
  ];
  if (groups?.tagName !== 'nav' || !groups.properties.ariaLabel || categories.length !== 3) problem('documentation needs three task groups in a named navigation region');
  for (const [i, group] of categories.entries()) {
    const title = elements(group).find(e => e.tagName === 'h3');
    const list = byClass(group, 'documentation-links');
    if (!title || !textContent(title).trim() || list?.tagName !== 'ul') problem(`documentation group ${i + 1} needs a heading and a list`);
    const hrefs = linksIn(list ?? {}).map(a => a.properties.href);
    for (const href of destinations[i] ?? []) if (!hrefs.includes(prefix + href)) problem(`documentation group ${i + 1}: missing ${prefix + href}`);
  }

  const versionLinks = heroLinks;
  if (!versionLinks.some((e) => e.properties.href === v2Index)) problem(`the home version links omit ${v2Index}`);
  const releaseLinks = versionLinks.filter((e) => e.properties.href.startsWith(`${GITHUB_URL}/releases/tag/`));
  for (const tag of [prerelease, release].filter(Boolean)) {
    const link = releaseLinks.find((e) => e.properties.href === `${GITHUB_URL}/releases/tag/${tag}`);
    if (!link || !textContent(link).includes(tag.slice(1))) problem(`the home version links need a text link to ${tag}`);
  }

  const main = elements(tree).find((e) => e.tagName === 'main');
  const links = linksIn(main ?? {});
  const linkText = (a) => (textContent(a).trim() || elements(a).filter((e) => e.tagName === 'img').map((img) => img.properties?.alt ?? '').join(' ')).replace(/\s+/g, ' ');
  const byText = new Map();
  for (const a of links) {
    const name = a.properties.ariaLabel ?? linkText(a);
    byText.set(name, new Set([...(byText.get(name) ?? []), String(a.properties.href)]));
  }
  for (const [name, hrefs] of byText) if (hrefs.size > 1) problem(`the link text "${name}" leads to ${hrefs.size} different addresses: ${[...hrefs].join(' ')}`);
  if (lang === 'ja') {
    for (const a of links) {
      const md = /^https:\/\/github\.com\/matsumotory\/ngx_mruby\/blob\/[^/]+\/(.+?\.md)(#|$)/.exec(String(a.properties.href));
      if (!md || md[1].startsWith('docs/ja/')) continue;
      const lang = a.properties.hrefLang ?? a.properties.hreflang;
      if (!linkText(a).includes('英語') || lang !== 'en') problem(`the link "${linkText(a)}" leads to ${md[1]}, which is in English, but its text does not say 英語 or it has no hreflang="en" (hreflang ${lang ?? 'none'})`);
    }
  }
  for (const img of nodes.filter((e) => e.tagName === 'img')) {
    const desc = `${img.properties?.src ?? ''} ${img.properties?.alt ?? ''}`;
    if (/bench/i.test(desc)) problem(`a benchmark image: <img src="${img.properties?.src}"> (site/README.md, "The home page example")`);
  }
  const text = visibleText(home);
  const figure = PERFORMANCE.exec(text);
  if (figure) problem(`a performance figure without its date and method: "${text.slice(Math.max(0, figure.index - 40), figure.index + 40).replace(/\s+/g, ' ')}" (site/README.md, "The home page example")`);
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
    checkHome(readHtml(html), lang, release, prerelease, (message) => problems.push(`${where}: ${message}`));
    // Keep the same tasks in the same heading groups in both indexes.
    const directory = byClass(readHtml(path.join(opt.dist, route, 'docs/index.html')), 'site-markdown-content');
    const outline = elements(directory).flatMap(node => {
      if (/^h[1-6]$/.test(node.tagName)) return [node.tagName];
      if (node.tagName !== 'a' || !node.properties.href?.startsWith('/')) return [];
      return [node.properties.href.split('#')[0].replace(/^\/ja\//, '/')];
    });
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
  console.log(`check-home: ok; ${HOME_PAGES.length} home pages with one quick start, three documentation groups and localized links; two guides preserve all six source snippets and their source/test links; ${guideLinks} edge-control guide links match the ledger`);
}

main();

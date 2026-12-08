// Check the static home pages and the two edge-control guides
// (docs/proposals/site.md, section 6). The home page introduces ngx_mruby,
// then gives installation, capabilities, examples, versions and docs in
// reading order. Each example shows its nginx and Ruby snippets together.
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

const SECTION_IDS = ['install-title', 'capabilities-title', 'samples-title', 'versions-title', 'docs-title'];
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
  for (const href of ['#install-title', docIndex]) {
    if (!heroLinks.some((a) => a.properties.href === href)) problem(`the hero has no action for ${href}`);
  }
  if (codeBlockTexts(hero).length) problem('the hero includes code before the install section');
  if (nodes.some((e) => e.properties?.dataModel || ['hero-trace', 'trace-legend', 'trace-input', 'trace-result', 'route-controls', 'v3-flow', 'v3-integration'].some((name) => hasClass(e, name)))) {
    problem('the home content includes an obsolete trace or interactive route example');
  }

  const install = section('install-title');
  for (const method of ['source', 'docker']) {
    const row = elements(install).find((e) => e.properties?.dataInstall === method);
    const blocks = codeBlockTexts(row ?? {});
    const code = blocks[0] ?? '';
    const commands = method === 'source'
      ? ['git clone --branch', '--with-http_ssl_module', 'sh build.sh', 'make install']
      : ['cd examples/agent-proxy', 'docker compose up --build --wait'];
    if (blocks.length !== 1 || commands.some((command) => !code.includes(command))) problem(`installation from ${method} needs its commands in one code block`);
  }
  const samples = section('samples-title');
  const items = elements(samples).filter((e) => hasClass(e, 'sample-item'));
  if (items.map((e) => e.properties?.dataExample).join() !== 'route,usage,budget') problem('the examples must show routing, streamed usage and charging in request order');
  for (const item of items) {
    const id = item.properties?.dataExample;
    const example = examples[id];
    const pair = byClass(item, 'sample-pair');
    const wanted = example && [example.nginx.code, example.ruby.code].map((text) => text.trimEnd());
    if (!pair || !wanted || codeBlockTexts(pair).join('\0') !== wanted.join('\0')) problem(`${id}: the pair does not match its nginx and Ruby source snippets`);
    if (example) {
      const hrefs = linksIn(item).map((a) => a.properties.href);
      for (const href of [example.nginx.href, example.ruby.href, example.test]) {
        if (!hrefs.includes(href)) problem(`${id}: no source or integration test link to ${href}`);
      }
    }
    if (elements(item).some((e) => e.tagName === 'details')) problem(`${id}: both snippets must be visible without disclosure`);
  }

  const versionLinks = [...heroLinks, ...linksIn(section('versions-title'))];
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
    if (/bench/i.test(desc)) problem(`a benchmark image: <img src="${img.properties?.src}"> (Q8)`);
  }
  const text = visibleText(home);
  const figure = PERFORMANCE.exec(text);
  if (figure) problem(`a performance figure without its date and method: "${text.slice(Math.max(0, figure.index - 40), figure.index + 40).replace(/\s+/g, ' ')}" (Q8)`);
}

function main() {
  const opt = args();
  const problems = [];
  let guideLinks = 0;
  const release = latestReleaseTag(opt.repo);
  const prerelease = latestPrereleaseTag(opt.repo);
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
  console.log(`check-home: ok; ${HOME_PAGES.length} home pages with static install steps and three nginx/Ruby examples, release status and localized links; ${guideLinks} edge-control guide links match the ledger`);
}

main();

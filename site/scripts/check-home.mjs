// The home page checks of step 3 (docs/proposals/site.md, section 6;
// 3.3 item 8; Q8 of section 7), on the built home pages / and /ja/, read
// without running scripts:
//
// - the AI gateway (AgentGatewayHome.astro): the section .v3-gateway
//   follows the shared dictionary; its code blocks are, in order, the parts
//   of proxy.rb and the log lines of the README, as agentGatewayExample
//   derives them from examples/agent-proxy; its table of routes gives, for
//   each request of the README, the model with the input mark and the id of
//   the provider and the credential with the result mark; its three steps
//   are an ordered list; the line of its sources gives the date of the last
//   change to the files and links that commit and the test; and its last
//   paragraph links the steps of the README that start the example;
// - the local trial (.v3-try) shows the commands, the request and the
//   response of examples/start/README.md;
// - no benchmark image (an <img> whose source or text says bench) and no
//   performance figure (a number with a unit of throughput or latency, or
//   a percentage of faster or slower), since performance appears only as
//   the perf lane's measurements with their date and method (Q8).
// - the hero (site/DESIGN.md, "Home page"): the heading over the full width,
//   then .v3-hero-body with the text, one action, the short traced example
//   and the status, in that order; the one action leads to the section on
//   trying the example locally (#try-title);
//   the status has two lines, the second with the release badge, and the
//   first links to the newest pre-release above the stable release when the
//   git tags have one (latestPrereleaseTag), and to no other release;
// - the shared dictionary (SharedDictHome.astro): the section .v3-shared-dict
//   follows the hero, comes before the section of the pre-release, shows
//   the request, the Ruby handler and the configuration of
//   HOME_SHARED_DICT_SAMPLE, in that order, as homeSharedDictBlocks derives
//   them from the test files,
//   and its .shared-dict-caption gives the date of the last change to the
//   files and links the case and that commit on GitHub;
// - what the pre-release gives now (V3Now.astro): the performance figures
//   of the page stand only in .now-measured, which gives the month of the
//   report in src/data/, callgrind, and a link to its pull request, and
//   whose table has the numbers of the report's rows; the PERFORMANCE
//   pattern below still applies to the rest of the page.
//
// - the links of main (WCAG 2.4.4 and 2.4.9; "Reading the planned use
//   cases" in docs/proposals/site.md): no two links share a text (or, for a
//   link without text, the alt of its image) and lead to different
//   addresses; and on /ja/, a link to a Markdown file of the repository on
//   GitHub outside docs/ja/, which is in English, says 英語 in its text and
//   has hreflang="en";
// - the links of the future use cases (.direction-usecase) lead to the row
//   of the use case in the ledger of docs/proposals/edge-control.md: an
//   <a id="row-..."> in the first cell of a row of its table, so that the
//   reader lands on the row with the features and the status: the row of its
//   own use case (row-<data-use-case>) in docs/proposals/edge-control.md,
//   and the text of each link holds the name of that row as the ledger
//   gives it;
// - the built guides/edge-control and ja/guides/edge-control link every row
//   of the ledger: the English text is the name of the row; the Japanese
//   text is 「…」の行を英語で読む： followed by the name of the row.
//
//   node scripts/check-home.mjs [--dist DIR] [--repo DIR]
import fs from 'node:fs';
import path from 'node:path';
import { elements, hasClass, readHtml, textContent, visibleText } from './lib/html.mjs';
import { loadSample } from './lib/samples.mjs';
import { agentGatewayExample } from '../src/lib/agent-gateway-example.mjs';
import { GITHUB_URL, HOME_PAGES, HOME_SHARED_DICT_SAMPLE, homeSharedDictBlocks } from './lib/site.mjs';
import { latestPrereleaseTag } from './lib/release-state.mjs';
import { HOME_PERF_REPORT, measuredMonth, readPerfReport } from './lib/perf-report.mjs';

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

function main() {
  const opt = args();
  const problems = [];
  // The text of each use-case link of the home pages, by language and row
  let guideLinks = 0;
  let files = 0;
  for (const [i, rel] of HOME_PAGES.entries()) {
    const route = i === 0 ? '' : 'ja';
    const html = path.join(opt.dist, route, 'index.html');
    const where = `/${route ? `${route}/` : ''}`;
    if (!fs.existsSync(html)) {
      problems.push(`${where}: missing in ${opt.dist}`);
      continue;
    }
    const tree = readHtml(html);
    const intro = elements(tree).find((e) => hasClass(e, 'v3-intro'));
    const heroText = intro && elements(intro).find((e) => hasClass(e, 'v3-hero-body'));
    if (!heroText || !elements(intro).some((e) => e.tagName === 'h1' && e.properties?.id === '_top')) problems.push(`${where}: the hero needs its full-width heading and .v3-hero-body`);
    const heroOrder = heroText && (heroText.children ?? []).filter((e) => e.type === 'element');
    const expectedOrder = ['home-copy', 'actions', 'hero-trace', 'v3-meta'];
    if (!heroOrder || heroOrder.length !== expectedOrder.length || heroOrder.some((e, i) => !hasClass(e, expectedOrder[i]))) problems.push(`${where}: the hero body must contain prose, action, short example, then release/CI context`);
    const actions = heroText ? elements(heroText).filter((e) => e.tagName === 'a' && (hasClass(e, 'button-primary') || hasClass(e, 'button-secondary') || hasClass(e, 'intro-link'))) : [];
    if (actions.length !== 1 || actions[0].properties?.href !== '#try-title') problems.push(`${where}: the hero has ${actions.length} action(s) (${actions.map((e) => e.properties?.href).join(', ')}), expected one to #try-title`);
    if (!elements(tree).some((e) => e.properties?.id === 'try-title')) problems.push(`${where}: no element #try-title for the hero's action`);
    const status = heroText && elements(heroText).find((e) => hasClass(e, 'v3-status'));
    const statusLines = status ? (status.children ?? []).filter((e) => e.tagName === 'p') : [];
    if (statusLines.length !== 2 || !elements(statusLines[1]).some((e) => hasClass(e, 'release-badge'))) problems.push(`${where}: the status of the hero is not two lines with the release badge on the second`);
    const prerelease = latestPrereleaseTag(opt.repo);
    const releaseLinks = statusLines[0] ? elements(statusLines[0]).filter((e) => e.tagName === 'a' && /\/releases\/tag\//.test(e.properties?.href ?? '')) : [];
    const expected = prerelease ? [`https://github.com/matsumotory/ngx_mruby/releases/tag/${prerelease}`] : [];
    if (JSON.stringify(releaseLinks.map((e) => e.properties.href)) !== JSON.stringify(expected)) problems.push(`${where}: the first line of the status links to ${releaseLinks.map((e) => e.properties?.href).join(', ') || 'no release'}, expected ${expected.join(', ') || 'none'} (the newest pre-release of the git tags)`);
    if (prerelease && (!statusLines[0] || !textContent(statusLines[0]).includes(prerelease.slice(1)))) problems.push(`${where}: the first line of the status does not name ${prerelease.slice(1)}`);
    // The measured change: its month, method and source beside the numbers.
    const report = readPerfReport(path.join(SITE, 'src', 'data', HOME_PERF_REPORT));
    const measured = elements(tree).find((e) => hasClass(e, 'now-measured'));
    if (!measured) problems.push(`${where}: no .now-measured with the measured change of ${report.head.tag}`);
    else {
      const mtext = visibleText(measured).replace(/\s+/g, ' ');
      const month = measuredMonth(report, route ? 'ja' : 'en');
      const heading = elements(measured).find((e) => /^h[23]$/.test(e.tagName));
      if (!heading || !textContent(heading).includes(month)) problems.push(`${where}: the heading of .now-measured does not give the month ${month}`);
      if (!mtext.includes('callgrind')) problems.push(`${where}: .now-measured does not name callgrind`);
      if (!elements(measured).some((e) => e.tagName === 'a' && e.properties?.href === report.source)) problems.push(`${where}: .now-measured does not link to ${report.source}`);
      const bodyRows = elements(measured).filter((e) => e.tagName === 'tbody').flatMap((b) => elements(b).filter((e) => e.tagName === 'tr'));
      if (!bodyRows.length) problems.push(`${where}: .now-measured has no table rows`);
      for (const tr of bodyRows) {
        const row = report.rows.find((r) => r.scenario === tr.properties?.dataScenario);
        const cells = elements(tr).filter((e) => e.tagName === 'td').map((e) => textContent(e).trim());
        const want = row && [row.base.toLocaleString('en-US'), row.head.toLocaleString('en-US'), row.change.replace('-', '\u2212')];
        if (!want || JSON.stringify(cells) !== JSON.stringify(want)) problems.push(`${where}: the row ${tr.properties?.dataScenario ?? '(no data-scenario)'} of .now-measured is ${cells.join(' | ')}, the report gives ${want ? want.join(' | ') : 'no such row'}`);
      }
    }
    // The shared dictionary: its place, its code and the line under it.
    const sections = elements(tree).filter((e) => e.tagName === 'section');
    // The sections of the home page in reading order (site/DESIGN.md,
    // "Layout", home page): one example after the hero, then the AI
    // gateway, the local trial and the integration, then what the
    // pre-release gives and its measured change, then the rest.
    const ORDER = ['v3-shared-dict', 'v3-gateway', 'v3-try', 'v3-integration', 'v3-now', 'now-measured', 'v3-protocols', 'v3-directions', 'v3-docs'];
    const order = sections.map((e) => ORDER.find((c) => hasClass(e, c))).filter(Boolean);
    if (order.join(' ') !== ORDER.join(' ')) problems.push(`${where}: the sections are ${order.join(', ')}, not ${ORDER.join(', ')} (DESIGN.md, home page)`);
    const dictAt = sections.findIndex((e) => hasClass(e, 'v3-shared-dict'));
    const nowAt = sections.findIndex((e) => hasClass(e, 'v3-now'));
    if (dictAt < 0) problems.push(`${where}: no section .v3-shared-dict`);
    else {
      if (nowAt >= 0 && dictAt > nowAt) problems.push(`${where}: the section .v3-shared-dict comes after .v3-now; it follows the hero`);
      let dict;
      try {
        dict = loadSample(HOME_SHARED_DICT_SAMPLE, opt.repo, where);
      } catch (e) {
        problems.push(e.message);
      }
      if (dict) {
        // In reading order (site/DESIGN.md, "Traced example"): the request
        // of the case, the Ruby handler, then the configuration.
        const dictBlocks = codeBlockTexts(sections[dictAt]);
        const derived = homeSharedDictBlocks(dict);
        const request = dict.shown.find((item) => item.key === 'request');
        const expected = [request.text.trimEnd(), ...['script', 'conf'].map((key) => derived.find((item) => item.key === key).text.replace(/\n$/, ''))];
        files += expected.length;
        if (dictBlocks.slice(0, expected.length).join('\0') !== expected.join('\0')) {
          problems.push(`${where}: the code blocks of .v3-shared-dict are not the request of ${dict.spec.request}, the handler of ${dict.spec.script.join(', ')} and then the configuration of ${dict.spec.conf}, as homeSharedDictBlocks derives them`);
        }
        const dictCaption = elements(sections[dictAt]).find((e) => hasClass(e, 'shared-dict-caption'));
        const dictLine = dictCaption ? textContent(dictCaption) : '';
        const hrefs = dictCaption ? elements(dictCaption).filter((e) => e.tagName === 'a').map((e) => e.attrs?.href ?? e.properties?.href ?? '') : [];
        if (!dictLine.includes(dict.date)) problems.push(`${where}: the line under the shared dictionary's code does not give the date ${dict.date}: "${dictLine.slice(0, 120)}"`);
        for (const [what, url] of [['case', `${GITHUB_URL}/blob/next/${dict.spec.case}`], ['commit', `${GITHUB_URL}/commit/${dict.commit}`]]) {
          if (!hrefs.includes(url)) problems.push(`${where}: the line under the shared dictionary's code does not link the ${what} (${url}); its links: ${hrefs.join(' ')}`);
        }
      }
    }
    // The rest of the page is read without the measured block.
    const kept = measured?.children;
    if (measured) measured.children = [];
    const text = visibleText(tree);
    if (measured) measured.children = kept;
    // The AI gateway: its code, its routes and the line of its sources.
    const gatewaySection = sections.find((e) => hasClass(e, 'v3-gateway'));
    let gateway;
    try {
      gateway = agentGatewayExample(opt.repo);
    } catch (e) {
      problems.push(e.message);
    }
    if (gatewaySection && gateway) {
      const expectedCode = [gateway.code.admit, gateway.code.readUsage, gateway.code.charge, gateway.code.logLines];
      files += expectedCode.length;
      const got = codeBlockTexts(gatewaySection);
      if (got.join('\0') !== expectedCode.join('\0')) problems.push(`${where}: the code blocks of .v3-gateway are not the parts of proxy.rb and the log lines of examples/agent-proxy, in that order`);
      const steps = elements(gatewaySection).filter((e) => e.tagName === 'ol' && hasClass(e, 'gateway-steps'));
      const items = steps[0] ? (steps[0].children ?? []).filter((e) => e.tagName === 'li') : [];
      if (items.map((e) => e.properties?.dataStep).join(' ') !== 'access event-filter log') problems.push(`${where}: the steps of .v3-gateway are not the access handler, the event filter and the log handler, in an ordered list`);
      for (const req of gateway.requests) {
        const row = elements(gatewaySection).find((e) => e.tagName === 'tr' && e.properties?.dataRequest === req.id);
        const marked = (cls) => (row ? elements(row).filter((e) => hasClass(e, cls)).map((e) => textContent(e)) : []);
        if (JSON.stringify(marked('trace-input')) !== JSON.stringify([req.model]) || JSON.stringify(marked('trace-result')) !== JSON.stringify([req.provider, req.credential])) {
          problems.push(`${where}: the row of ${req.id} in .v3-gateway marks ${marked('trace-input').join(', ')} as input and ${marked('trace-result').join(', ')} as result, not ${req.model}, then ${req.provider} and ${req.credential}`);
        }
        if (row && !textContent(row).includes(`${req.header}: ${req.scheme}${req.credential}`)) problems.push(`${where}: the row of ${req.id} in .v3-gateway does not give ${req.header}: ${req.scheme}${req.credential}`);
      }
      const sourceLine = elements(gatewaySection).find((e) => hasClass(e, 'gateway-source'));
      const sourceHrefs = sourceLine ? elements(sourceLine).filter((e) => e.tagName === 'a').map((e) => e.properties?.href ?? '') : [];
      if (!sourceLine || !textContent(sourceLine).includes(gateway.date)) problems.push(`${where}: the line of the sources of .v3-gateway does not give the date ${gateway.date}`);
      for (const url of [`${GITHUB_URL}/commit/${gateway.commit}`, `${GITHUB_URL}/blob/next/test/t/cases/agent_reference.rb`]) {
        if (!sourceHrefs.includes(url)) problems.push(`${where}: the line of the sources of .v3-gateway does not link ${url}`);
      }
      const last = elements(gatewaySection).filter((e) => e.tagName === 'p').at(-1);
      const readme = `${GITHUB_URL}/blob/next/examples/agent-proxy/README.md#start-the-proxy`;
      if (!last || !elements(last).some((e) => e.tagName === 'a' && e.properties?.href === readme)) problems.push(`${where}: the last paragraph of .v3-gateway does not link ${readme}`);
    } else if (!gatewaySection) problems.push(`${where}: no section .v3-gateway`);
    // The local trial: the commands, the request and the response of the
    // walkthrough of examples/start, which examples.yml runs.
    const walkthrough = fs.readFileSync(path.join(opt.repo, 'examples/start/README.md'), 'utf8');
    const startBlock = walkthrough.match(/```console\n([\s\S]*?)\n```/)?.[1] ?? '';
    const requestBlock = walkthrough.match(/```console\n\$ (curl -K client\.conf[^\n]+)\n(\{[\s\S]*?\})\n```/);
    const trySection = sections.find((e) => hasClass(e, 'v3-try'));
    const tryBlocks = trySection ? codeBlockTexts(trySection) : [];
    const wantTry = [startBlock.split('\n').filter((l) => l.startsWith('$ ')).map((l) => l.slice(2)).join('\n'), requestBlock?.[1], requestBlock?.[2]];
    files += wantTry.length;
    if (tryBlocks.join('\0') !== wantTry.join('\0')) problems.push(`${where}: the code blocks of .v3-try are not the commands, the request and the response of examples/start/README.md`);
    for (const img of elements(tree).filter((e) => e.tagName === 'img')) {
      const desc = `${img.properties?.src ?? ''} ${img.properties?.alt ?? ''}`;
      if (/bench/i.test(desc)) problems.push(`${where}: a benchmark image: <img src="${img.properties?.src}"> (Q8)`);
    }
    // The links of main: one text, one destination; and the language of an
    // English document said on the Japanese page.
    const main = elements(tree).find((e) => e.tagName === 'main');
    const links = elements(main ?? {}).filter((e) => e.tagName === 'a' && e.properties?.href);
    const linkText = (a) => (textContent(a).trim() || elements(a).filter((e) => e.tagName === 'img').map((img) => img.properties?.alt ?? '').join(' ')).replace(/\s+/g, ' ');
    const byText = new Map();
    for (const a of links) byText.set(linkText(a), new Set([...(byText.get(linkText(a)) ?? []), String(a.properties.href)]));
    for (const [name, hrefs] of byText) if (hrefs.size > 1) problems.push(`${where}: the link text "${name}" leads to ${hrefs.size} different addresses: ${[...hrefs].join(' ')}`);
    if (route === 'ja') {
      for (const a of links) {
        const md = /^https:\/\/github\.com\/matsumotory\/ngx_mruby\/blob\/[^/]+\/(.+?\.md)(#|$)/.exec(String(a.properties.href));
        if (!md || md[1].startsWith('docs/ja/')) continue;
        const lang = a.properties.hrefLang ?? a.properties.hreflang;
        if (!linkText(a).includes('英語') || lang !== 'en') problems.push(`${where}: the link "${linkText(a)}" leads to ${md[1]}, which is in English, but its text does not say 英語 or it has no hreflang="en" (hreflang ${lang ?? 'none'})`);
      }
    }
    // The links of the future use cases lead to their rows of the ledger
    const ledger = fs.readFileSync(path.join(opt.repo, 'docs/proposals/edge-control.md'), 'utf8');
    const rows = new Map();
    for (const line of ledger.split('\n')) {
      const m = /^\| <a id="(row-[^"]+)"><\/a>\[([^\]]+)\]\(#/.exec(line);
      if (m) rows.set(m[1], m[2]);
    }
    const cases = elements(main ?? {}).filter((e) => hasClass(e, 'direction-usecase'));
    if (!cases.length) problems.push(`${where}: no .direction-usecase`);
    for (const item of cases) {
      const a = elements(item).find((e) => e.tagName === 'a' && e.properties?.href);
      const [file, fragment = ''] = a ? String(a.properties.href).split('#') : [''];
      const row = rows.get(fragment);
      const own = `row-${item.properties?.dataUseCase}`;
      if (!row) problems.push(`${where}: the link of the use case ${item.properties?.dataUseCase} leads to #${fragment}, not to the <a id="row-..."> of a row of the ledger in docs/proposals/edge-control.md`);
      else if (fragment !== own) problems.push(`${where}: the link of the use case ${item.properties?.dataUseCase} leads to #${fragment}, the row of another use case, not to #${own}`);
      else if (!file.endsWith('/docs/proposals/edge-control.md')) problems.push(`${where}: the link of the use case ${item.properties?.dataUseCase} leads to ${file}, not to docs/proposals/edge-control.md`);
      else if (!linkText(a).includes(row)) problems.push(`${where}: the link of the use case ${item.properties?.dataUseCase} says "${linkText(a)}", without the name of its row of the ledger, "${row}"`);
    }
    const figure = PERFORMANCE.exec(text);
    if (figure) problems.push(`${where}: a performance figure without its date and method: "${text.slice(Math.max(0, figure.index - 40), figure.index + 40).replace(/\s+/g, ' ')}" (Q8)`);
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
      // ledger>. The home pages show a few rows with a short link that holds
      // the name of the row (checked above).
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
  console.log(`check-home: ok; ${HOME_PAGES.length} home pages show the ${files} code blocks of the shared dict, the AI gateway and the local trial as their files give them, with the date and the commit of the examples; performance figures only in the measured block, with its month, method and source, and none elsewhere; every link text of main leads to one address, and on /ja/ the links to English documents say so; the ${guideLinks} links of the two guides to the rows of the ledger name the rows as the ledger does`);
}

main();

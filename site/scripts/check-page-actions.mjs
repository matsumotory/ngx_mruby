// The row under the page title that hands a page to an agent
// (site/DESIGN.md, "Handing a page to an agent"), on every page of both
// versions and languages.
//
//   node scripts/check-page-actions.mjs [--dist DIR] [--browser]
//
// Without --browser (part of npm run check), on the built HTML:
// - every page made from a Markdown source has one row, directly after its
//   title, and the home pages and 404.html have none;
// - the row names the Markdown of its own page: that file exists, and the
//   page under /ja/ without a Japanese source names the English one;
// - the prompt on the page is the text of scripts/lib/page-actions.mjs, and
//   every URL in it is a file of the built site, of the same version except
//   the pointer from v3 to the index of v2;
// - of the release notes, only those of the newest stable release in the git
//   tags, those of v3.0.0 until it has its tag and the guide for the move to
//   v3 ask to move to "this version"; the others ask for a newer one;
// - the links that open an agent carry the same text, in the documented
//   forms and under the documented length.
//
// With --browser (npm run check:browser):
// - on every page, in Chromium, the two buttons put exactly the prompt and
//   the bytes of the page's Markdown file on the clipboard;
// - on PAGES, in the two patterns of lib/patterns.mjs, by keyboard: the
//   buttons take Enter and Space, the copied text shows over the page
//   without moving anything, also at 200% text, Escape closes it, and it
//   closes when the focus goes on; when the browser refuses the clipboard
//   or the Markdown is missing, the text or its URL shows selected and the
//   button says so in the same box; a prompt copied while the Markdown is
//   on its way stays on the clipboard; the row is not printed; without
//   JavaScript, the link to the Markdown stands in place of the buttons.
import fs from 'node:fs';
import path from 'node:path';
import { elements, hasClass, readHtml, textContent } from './lib/html.mjs';
import { PAGE_ACTION_LABELS, pageActions } from './lib/page-actions.mjs';
import { PHONE, patternsFor } from './lib/patterns.mjs';
import { newestFirst, repoTags } from './lib/release-notes.mjs';
import { distDir, finish, htmlFiles, loadManifest, manifestFile, pageOfRoute, repoDir, routeOfFile, SITE_URL, v2ManifestFile } from './lib/site.mjs';

let dist = distDir;
let browserCheck = false;
for (let args = process.argv.slice(2); args.length;) {
  const arg = args.shift();
  if (arg === '--browser') browserCheck = true;
  else if (arg === '--dist' && args.length) dist = path.resolve(args.shift());
  else throw new Error(`unknown argument ${arg}`);
}
// The first is the page of the prototype; then a long English guide, an
// English page under /ja/, the index of v2 with its badges, and a Japanese
// release note of v2.
const PAGES = ['/ja/guides/routing/', '/guides/install/', '/ja/reference/directives/', '/v2/', '/v2/ja/releases/v2.8.2/'];
// The shorter of the documented limits of the two forms.
const MAX_PROMPT = 14000;

const v2 = loadManifest(v2ManifestFile);
const manifests = { '': loadManifest(manifestFile), '/v2': v2.pages };
const tags = { '': repoTags(repoDir), '/v2': repoTags(v2.tree) };
// The versions that a release note may ask to move to, from the tags alone
const newest = (base, pattern) => tags[base].filter((tag) => pattern.test(tag)).sort(newestFirst)[0];
const moveTargets = {
  '': ['migration', newest('', /^v\d+\.\d+\.\d+$/), ...(tags[''].includes('v3.0.0') ? [] : ['v3.0.0'])],
  '/v2': [newest('/v2', /^v2\.\d+\.\d+$/)],
};
const moves = [];
const problems = [];
const rows = [];
for (const file of htmlFiles(dist, { v2: true })) {
  const base = file.startsWith('v2/') ? '/v2' : '';
  const route = routeOfFile(base ? file.slice('v2/'.length) : file);
  const page = route === null ? undefined : pageOfRoute(manifests[base], route).page;
  const all = elements(readHtml(path.join(dist, file)));
  const found = all.filter((el) => el.tagName === 'page-actions');
  if (!page || page.home) {
    if (found.length) problems.push(`${file}: a row of page actions on a page without a Markdown source`);
    continue;
  }
  if (found.length !== 1) {
    problems.push(`${file}: ${found.length} rows of page actions, expected one`);
    continue;
  }
  const [row] = found;
  const fail = (what) => problems.push(`${file}: ${what}`);
  const lang = /^ja(\/|$)/.test(route) ? 'ja' : 'en';
  const want = pageActions({ lang, route: page.route, base, tags: tags[base] });
  const labels = PAGE_ACTION_LABELS[lang];
  const siblings = all.find((el) => el.children.includes(row)).children.filter((el) => el.type === 'element');
  if (siblings[siblings.indexOf(row) - 1]?.properties.id !== '_top') fail('the row does not follow the page title');
  if (row.properties.lang !== lang) fail(`the row has lang ${row.properties.lang}, not ${lang}`);
  const inside = elements(row);
  const part = (name) => inside.find((el) => hasClass(el, name));
  const markdown = `${base}/markdown/${page.route || 'index'}.md`;
  if (!fs.existsSync(path.join(dist, markdown))) fail(`${markdown} is not a file of the built site`);
  if (part('action-page')?.properties.dataMarkdown !== markdown) fail(`the copy button of the page does not name ${markdown}`);
  if (part('action-markdown')?.properties.href !== markdown) fail(`the link without JavaScript does not lead to ${markdown}`);
  for (const [name, label] of [['action-prompt', labels.prompt], ['action-page', labels.page]]) {
    if (!part(name) || textContent(part(name)).trim() !== label) fail(`${name} is not labeled "${label}"`);
  }
  const prompt = part('action-text') ? textContent(part('action-text')) : '';
  if (prompt !== want.text) fail(`the prompt on the page is not the text of page-actions.mjs: "${prompt.slice(0, 60)}"`);
  if (/[|]/.test(prompt)) fail('the prompt holds a mark of a line break');
  if (prompt.length > MAX_PROMPT) fail(`a prompt of ${prompt.length} characters, over ${MAX_PROMPT}`);
  const urls = prompt.match(/https?:\/\/[^\s]+/g) ?? [];
  const index = `${SITE_URL}${base}${lang === 'ja' ? '/ja' : ''}/llms.txt`;
  for (const url of [SITE_URL + markdown, index]) if (!urls.includes(url)) fail(`the prompt does not name ${url}`);
  for (const url of urls) {
    const { origin, pathname } = new URL(url);
    if (origin !== SITE_URL || !fs.existsSync(path.join(dist, pathname))) fail(`the prompt names ${url}, not a file of the built site`);
    if (base ? !pathname.startsWith('/v2/') : pathname.startsWith('/v2/') && !pathname.endsWith('/llms.txt')) fail(`the prompt of ${base || 'v3'} names ${url} of the other version`);
  }
  if (want.kind === 'upgrade') {
    const note = page.route.replace(/^(ja\/)?releases\/?/, '');
    const target = moveTargets[base].includes(note);
    const [asked, other] = [/ to this version\.|をこの版へ/, / to a newer version\.|を新しい版へ/].map((re) => re.test(prompt));
    if (asked !== target || other === target) fail(`the prompt of the release notes asks to move to ${asked ? 'this' : 'a newer'} version; the tags say ${target ? 'this' : 'a newer'} version`);
    if (asked) moves.push(`${base}/${page.route}`);
  }
  const open = inside.filter((el) => hasClass(el, 'action-open')).map((el) => [textContent(el), el.properties.href]);
  for (const [i, [label, prefix]] of [[labels.claude, 'claude://code/new?q='], [labels.codex, 'codex://new?prompt=']].entries()) {
    const [text, href] = open[i] ?? [];
    if (text !== label || !href?.startsWith(prefix) || decodeURIComponent(href.slice(prefix.length)) !== want.text || /[\s"]/.test(href)) fail(`the link "${label}" does not carry the prompt as ${prefix}`);
  }
  rows.push({ url: `/${file.slice(0, -'index.html'.length)}`, lang, kind: want.kind, prompt: want.text, markdown, file: path.join(dist, markdown) });
}
const kinds = Object.entries(Object.groupBy(rows, (r) => r.kind)).map(([kind, list]) => `${list.length} ${kind}`).join(', ');
const staticSummary = `${rows.length} pages of both versions and languages hand over their own Markdown (${kinds}); ${moves.length} ask to move to their version (${moves.filter((m) => !m.includes('/ja/')).join(' ')}, and in Japanese)`;
if (!browserCheck || problems.length) finish('check-page-actions', problems, staticSummary);
else {
  const { chromium, webkit } = await import('playwright');
  const { serve } = await import('./lib/serve.mjs');
  const server = await serve(dist);
  const text = (row) => fs.readFileSync(row.file, 'utf8');
  const copied = (tab, row) => tab.waitForFunction((want) => document.querySelector('page-actions [role="status"]').textContent === want, PAGE_ACTION_LABELS[row.lang].copied, { timeout: 5000 });
  try {
    // The bytes of the clipboard, on every page
    const browser = await chromium.launch();
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, permissions: ['clipboard-read', 'clipboard-write'] });
    const tab = await context.newPage();
    for (const row of rows) {
      await tab.goto(server.url + row.url, { waitUntil: 'domcontentloaded' });
      for (const [name, want] of [['action-page', text(row)], ['action-prompt', row.prompt]]) {
        await tab.evaluate(() => navigator.clipboard.writeText(''));
        await tab.locator(`.${name}`).click();
        await copied(tab, row).catch(() => problems.push(`${row.url}: ${name} does not confirm a copy`));
        const got = await tab.evaluate(() => navigator.clipboard.readText());
        if (got !== want) problems.push(`${row.url}: ${name} copied ${got.length} characters, not the ${want.length} expected`);
        await tab.evaluate(() => { document.querySelector('page-actions [role="status"]').textContent = ''; });
      }
    }
    await browser.close();

    // Keyboard, layout, refusal and no JavaScript, on PAGES
    const geometry = () => ({
      height: document.documentElement.scrollHeight,
      boxes: [...document.querySelectorAll('h1#_top, page-actions, page-actions > :is(button, a), .site-markdown-content')].filter((el) => el.getClientRects().length).map((el) => {
        const { x, y, width, height } = el.getBoundingClientRect();
        return [x + scrollX, y + scrollY, width, height].map((v) => Math.round(v * 2) / 2).join(' ');
      }).join(', '),
    });
    const buttonLabel = (name) => {
      const button = document.querySelector(`.${name}`);
      const [box, label] = [button, button.querySelector('span')].map((el) => el.getBoundingClientRect());
      return { text: button.textContent.trim(), fits: label.left >= box.left - 0.5 && label.right <= box.right + 0.5 && label.top >= box.top && label.bottom <= box.bottom };
    };
    const shownText = () => {
      const el = document.querySelector('.action-text');
      if (el.hidden) return null;
      el.scrollIntoView({ block: 'center' });
      const box = el.getBoundingClientRect();
      const at = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
      return {
        text: el.textContent, selected: String(getSelection()), onTop: el.contains(at),
        rowFits: [...document.querySelectorAll('page-actions > :is(button, a)')].every((b) => b.getBoundingClientRect().right <= box.right + 0.5 && b.scrollWidth <= b.clientWidth + 1),
        fits: box.left >= 0 && box.right <= innerWidth && el.scrollWidth <= el.clientWidth + 1 && document.documentElement.scrollWidth <= innerWidth,
      };
    };
    for (const engine of [chromium, webkit]) {
      const engineName = engine.name();
      const tabKey = engine === webkit ? 'Alt+Tab' : 'Tab';
      const browser = await engine.launch();
      for (const url of PAGES) for (const { width, height } of patternsFor(engineName)) {
        const row = rows.find((r) => r.url === url);
        const label = `${engineName} ${url} ${width}`;
        const fail = (what) => problems.push(`${label}: ${what}`);
        if (!row) {
          fail('not a page with a row');
          continue;
        }
        const load = async (options, script) => {
          const context = await browser.newContext({ viewport: { width, height }, ...options });
          const tab = await context.newPage();
          if (script) await tab.addInitScript(script);
          await tab.goto(server.url + url, { waitUntil: 'load' });
          return { context, tab };
        };
        const focusOn = async (tab, name) => {
          for (let i = 0; i < 80; i++) {
            await tab.keyboard.press(tabKey, { delay: 30 });
            if (await tab.evaluate((n) => document.activeElement?.classList.contains(n), name)) return true;
          }
          fail(`the ${tabKey} key does not reach ${name}`);
          return false;
        };
        for (const zoom of [100, 200]) {
          const { context, tab } = await load(engine === chromium ? { permissions: ['clipboard-read', 'clipboard-write'] } : {});
          if (zoom === 200) await tab.evaluate(() => { document.documentElement.style.fontSize = '32px'; });
          await tab.evaluate(() => document.fonts.ready);
          const before = JSON.stringify(await tab.evaluate(geometry));
          const still = async (when) => {
            const now = JSON.stringify(await tab.evaluate(geometry));
            if (now !== before) fail(`${zoom}% text: the layout changes ${when}: ${before} to ${now}`);
          };
          if (await focusOn(tab, 'action-prompt')) {
            await tab.keyboard.press('Enter');
            await copied(tab, row).catch(() => fail('Enter on the prompt button copies nothing'));
            const shown = await tab.evaluate(shownText);
            if (shown?.text !== row.prompt) fail('the copied prompt is not shown');
            else if (!shown.fits || !shown.onTop || !shown.rowFits) fail(`${zoom}% text: the shown prompt is covered or cut, or the row is wider than the text: ${JSON.stringify({ ...shown, text: undefined })}`);
            await still('while the prompt is shown');
            await tab.keyboard.press('Escape');
            if (await tab.evaluate(shownText)) fail('Escape does not close the shown prompt');
            if (!await tab.evaluate(() => document.activeElement?.classList.contains('action-prompt'))) fail('Escape moves the focus away from the button');
          }
          if (await focusOn(tab, 'action-page')) {
            // The status of the first copy ends before the second starts
            await tab.waitForFunction(() => document.querySelector('page-actions [role="status"]').textContent === '');
            await tab.keyboard.press('Space');
            await copied(tab, row).catch(() => fail('Space on the page button copies nothing'));
            await still('while the page button confirms');
            await tab.waitForFunction(() => document.querySelector('page-actions [role="status"]').textContent === '');
            await still('after the confirmation');
          }
          // Going on to the page closes the shown prompt
          await tab.locator('.action-prompt').click();
          await tab.waitForFunction(() => !document.querySelector('.action-text').hidden);
          for (let i = 0; i < 5; i++) await tab.keyboard.press(tabKey, { delay: 30 });
          if (await tab.evaluate(shownText)) fail('the shown prompt stays when the focus goes on');
          const links = await tab.locator('.action-open').evaluateAll((els) => els.filter((el) => el.getClientRects().length).length);
          if (links !== (width === PHONE.width ? 0 : 2)) fail(`${links} links that open an agent are shown`);
          if (await tab.locator('.action-markdown').isVisible()) fail('the link of the page without JavaScript is shown with it');
          await tab.emulateMedia({ media: 'print' });
          if (await tab.locator('page-actions').isVisible()) fail('the row is printed');
          await context.close();
        }
        const labels = PAGE_ACTION_LABELS[row.lang];
        const says = async (tab, name, want) => {
          await tab.waitForFunction(([n, w]) => document.querySelector(`.${n}`).textContent.trim() === w, [name, want], { timeout: 5000 }).catch(() => fail(`${name} does not say "${want}"`));
          if (!(await tab.evaluate(buttonLabel, name)).fits) fail(`"${want}" leaves the box of ${name}`);
        };
        // The browser refuses the clipboard, or the Markdown is missing
        const refused = await load({}, () => {
          for (const name of ['write', 'writeText']) Object.defineProperty(navigator.clipboard, name, { value: () => Promise.reject(new DOMException('refused', 'NotAllowedError')) });
        });
        await refused.tab.evaluate(() => document.fonts.ready);
        const before = JSON.stringify(await refused.tab.evaluate(geometry));
        for (const [name, want, missing] of [['action-prompt', row.prompt], ['action-page', text(row)], ['action-page', server.url + row.markdown, true]]) {
          const when = missing ? 'when the Markdown is missing' : 'when the clipboard is refused';
          if (missing) await refused.tab.route('**/*.md', (route) => route.fulfill({ status: 404, body: '' }));
          await refused.tab.locator(`.${name}`).click();
          await says(refused.tab, name, labels.failed);
          if (await refused.tab.evaluate(() => document.querySelector('page-actions [role="status"]').textContent) !== labels.select) fail(`${name}: no message ${when}`);
          const shown = await refused.tab.evaluate(shownText);
          if (shown?.text !== want || shown.selected.trim() !== want.trim()) fail(`${name}: the text is not shown selected ${when}`);
          if (JSON.stringify(await refused.tab.evaluate(geometry)) !== before) fail(`${name}: the layout changes ${when}`);
          await refused.tab.keyboard.press('Escape');
          if (!await refused.tab.evaluate((n) => document.activeElement?.classList.contains(n), name)) fail(`${name}: Escape does not return the focus to the button`);
          await says(refused.tab, name, name === 'action-page' ? labels.page : labels.prompt);
        }
        await refused.context.close();
        // A prompt copied while the Markdown is on its way: the last press counts
        const slow = await load(engine === chromium ? { permissions: ['clipboard-read', 'clipboard-write'] } : {});
        let answered;
        const answer = new Promise((resolve) => { answered = resolve; });
        await slow.tab.route('**/*.md', async (route) => {
          await new Promise((resolve) => { setTimeout(resolve, 1500); });
          await route.continue().catch(() => {});
          answered();
        });
        await slow.tab.locator('.action-page').click();
        await says(slow.tab, 'action-page', labels.copying);
        await slow.tab.locator('.action-prompt').click();
        await says(slow.tab, 'action-prompt', labels.copied);
        await says(slow.tab, 'action-page', labels.page);
        await answer;
        await slow.tab.waitForTimeout(300);
        if ((await slow.tab.evaluate(buttonLabel, 'action-page')).text !== labels.page) fail('the page button confirms a copy that a later press replaced');
        if (engine === chromium && await slow.tab.evaluate(() => navigator.clipboard.readText()) !== row.prompt) fail('a slow copy of the page replaces the prompt copied after it');
        await slow.context.close();
        // Without JavaScript
        const plain = await load({ javaScriptEnabled: false });
        if (await plain.tab.locator('page-actions button:visible').count()) fail('a copy button is shown without JavaScript');
        const link = plain.tab.locator('.action-markdown');
        if (!await link.isVisible()) fail('no link to the Markdown without JavaScript');
        else if (await (await plain.context.request.get(server.url + await link.getAttribute('href'))).text() !== text(row)) fail('the link without JavaScript does not answer with the Markdown');
        await plain.context.close();
      }
      await browser.close();
    }
  } finally {
    await server.close();
  }
  finish('check-page-actions', problems, `${staticSummary}; both buttons of every page copy exactly their prompt and their Markdown file in Chromium; keyboard, layout at 100% and 200% text, a refused clipboard, a slow and a missing Markdown file, print and no JavaScript on ${PAGES.length} pages in Chromium and WebKit`);
}

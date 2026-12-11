// The checks of the deployment (site/README.md, "Deployment and previews") on the live
// site, after the switch of ngx.mruby.org to the deployment from next.
// The post-deploy CI job runs it against that run's artifact, after the
// equivalent public GitHub policy/SHA check; a session can also run it by
// hand ("The site" in AGENTS.md).
//
//   node scripts/check-live.mjs [--dist DIR] [--url URL] [--wait SECONDS] [--interval SECONDS] [--fetch-timeout SECONDS] [--only-pages] [--no-gh] [--no-lighthouse]
//
// - Each page of LIVE_ROUTES (lib/live-pages.mjs: the home page and the
//   other pages that screenshots-live.mjs, the next step of the job,
//   compares, in both languages) answers 200, and its body is the
//   index.html of that route in the built site in --dist (default
//   site/dist). Build the commit that the deployment came from first (the
//   last line of the output prints the commit of the latest deployment),
//   since the last-updated dates and the example's commit differ between
//   commits. Right after a deploy, the CDN in front of GitHub Pages can
//   still answer with its copy of the earlier build: the pages carry
//   cache-control: max-age=600, the CDN does not honor the request's
//   cache-control: no-cache, it leaves the query string out of its cache
//   key, and each URL has its own cache entry, so one page can be the new
//   build while another is still the earlier one. A rebuild of the same
//   commit (after every release) differs from the cached copies only in a
//   few bytes. The check therefore fetches every page that is not the
//   build yet again every --interval seconds (default 30), until all of
//   them are the build or --wait seconds (default 600, the max-age) have
//   passed since the first attempt; --wait 0 fetches once. Each fetch
//   stops after --fetch-timeout seconds (default 15), so the check ends
//   at most that long after --wait, and a fetch that fails or stops
//   counts as not the build. It prints each attempt, with the status and the cache headers
//   of each page that is not the build, and fails when a page still
//   differs after the last attempt. A route whose index.html is missing in
//   --dist fails at once;
// - http://ngx.mruby.org/ answers with a redirect (301 or 308) to
//   https://ngx.mruby.org/ (Enforce HTTPS);
// - each file of VERBATIM_FILES (the Google verification file) answers 200
//   with its bytes and SHA-256 unchanged;
// - with gh (left out with --no-gh): the github-pages environment has custom
//   branch policies, which list only the branch next, and the latest
//   deployment to it came from next;
// - Lighthouse (left out with --no-lighthouse) on the live home page, in
//   Playwright's Chromium: the scores of its four categories are printed,
//   and a failed accessibility audit is a problem, as in
//   check-lighthouse.mjs.
//
// Exit status: 0 when every check passes, 1 otherwise, 2 on a usage error.
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { distDir, finish, VERBATIM_FILES } from './lib/site.mjs';
import { EXTERNAL_BADGE_URLS } from './lib/project-badges.mjs';
import { LIVE_ROUTES } from './lib/live-pages.mjs';

const REPO = 'matsumotory/ngx_mruby';
const BRANCH = 'next';

const USAGE = 'usage: node scripts/check-live.mjs [--dist DIR] [--url URL] [--wait SECONDS] [--interval SECONDS] [--fetch-timeout SECONDS] [--only-pages] [--no-gh] [--no-lighthouse]';
const usageError = (message) => {
  console.error(`check-live.mjs: ${message}`);
  console.error(USAGE);
  process.exit(2);
};

// --only-pages runs the check of the pages alone (test-check-live.mjs runs
// it against a local server); the other checks need the published site.
function args() {
  const a = process.argv.slice(2);
  const out = { dist: distDir, url: 'https://ngx.mruby.org', wait: 600, interval: 30, fetchTimeout: 15, onlyPages: false, gh: true, lighthouse: true };
  for (let i = 0; i < a.length; i++) {
    if (a[i] === '--dist' && i + 1 < a.length) out.dist = path.resolve(a[++i]);
    else if (a[i] === '--url' && i + 1 < a.length) out.url = a[++i].replace(/\/$/, '');
    else if (a[i] === '--wait' || a[i] === '--interval' || a[i] === '--fetch-timeout') {
      const value = a[i + 1];
      if (value === undefined || !/^\d+$/.test(value)) usageError(`${a[i]} takes a whole number of seconds, not ${value === undefined ? 'nothing' : JSON.stringify(value)}`);
      out[a[i].slice(2).replace(/-(\w)/g, (_, c) => c.toUpperCase())] = Number(value);
      i++;
    } else if (a[i] === '--only-pages') out.onlyPages = true;
    else if (a[i] === '--no-gh') out.gh = false;
    else if (a[i] === '--no-lighthouse') out.lighthouse = false;
    else usageError(`unknown argument ${a[i]}`);
  }
  if (out.interval === 0) usageError('--interval takes at least 1 second');
  if (out.fetchTimeout === 0) usageError('--fetch-timeout takes at least 1 second');
  return out;
}

const opt = args();
const problems = [];
const notes = [];
const sha256 = (buffer) => crypto.createHash('sha256').update(buffer).digest('hex');
const get = async (url, redirect = 'follow') => {
  const response = await fetch(url, { redirect, headers: { 'cache-control': 'no-cache' } });
  return { response, body: Buffer.from(await response.arrayBuffer()) };
};

// The pages and their index.html in the build. While a page is not the
// build (a copy of the earlier build that the CDN or the origin still
// serves, an error status, or a fetch that failed), fetch it again every
// opt.interval seconds until opt.wait seconds have passed since the first
// attempt (see the top of this file). A fetch that has not ended after
// opt.fetchTimeout seconds is stopped and counts as failed.
const CACHE_HEADERS = ['x-cache', 'age', 'etag', 'last-modified'];
const fetchPage = async (route) => {
  try {
    const response = await fetch(`${opt.url}${route}`, { headers: { 'cache-control': 'no-cache' }, signal: AbortSignal.timeout(opt.fetchTimeout * 1000) });
    const body = Buffer.from(await response.arrayBuffer());
    const cache = CACHE_HEADERS.map((h) => `${h} ${response.headers.get(h) ?? '-'}`).join(', ');
    return { status: response.status, body, text: `${response.status}, ${body.length} bytes, SHA-256 ${sha256(body)} (${cache})` };
  } catch (error) {
    return { status: null, body: null, text: `the fetch failed: ${error.cause?.code ?? error.name}: ${error.cause?.message ?? error.message}` };
  }
};
{
  const wants = new Map();
  for (const route of LIVE_ROUTES) {
    const local = path.join(opt.dist, route.slice(1), 'index.html');
    if (fs.existsSync(local)) wants.set(route, { local, bytes: fs.readFileSync(local) });
    else problems.push(`${local} is missing: build the deployed commit first, or pass --dist`);
  }
  const started = Date.now();
  const seconds = () => Math.round((Date.now() - started) / 1000);
  const last = new Map();
  let pending = [...wants.keys()], attempt = 0;
  while (pending.length) {
    attempt++;
    const at = seconds();
    const results = await Promise.all(pending.map(fetchPage));
    pending.forEach((route, i) => last.set(route, results[i]));
    pending = pending.filter((route) => !(last.get(route).status === 200 && last.get(route).body.equals(wants.get(route).bytes)));
    console.log(`${opt.url} attempt ${attempt} at ${at} s: ${wants.size - pending.length} of ${wants.size} pages are the build${pending.length ? '; not yet:' : ''}`);
    for (const route of pending) console.log(`  ${route}: ${last.get(route).text}`);
    const left = opt.wait - seconds();
    if (!pending.length || left <= 0) break;
    await new Promise((resolve) => setTimeout(resolve, Math.min(opt.interval, left) * 1000));
  }
  for (const route of pending) {
    const { local, bytes } = wants.get(route);
    const { status, text } = last.get(route);
    if (status !== 200) problems.push(`${opt.url}${route}: ${status === null ? text : `status ${status}, not 200`} at the last of ${attempt} attempts, ${seconds()} s after the first`);
    else problems.push(`${opt.url}${route}: the body (${text}) differs from ${local} (${bytes.length} bytes) at the last of ${attempt} attempts, ${seconds()} s after the first: is --dist the build of the deployed commit?`);
  }
  notes.push(`${opt.url}: ${wants.size - pending.length} of ${LIVE_ROUTES.length} pages are the build after ${attempt} attempt(s) in ${seconds()} s`);
}

if (opt.onlyPages) {
  for (const note of notes) console.log(note);
  finish('check-live', problems, `${opt.url}: the pages only (--only-pages)`);
  process.exit(0);
}

// http:// redirects to https://.
{
  const plain = opt.url.replace(/^https:/, 'http:');
  const { response } = await get(`${plain}/`, 'manual');
  const location = response.headers.get('location');
  if (![301, 308].includes(response.status) || location !== `${opt.url}/`) {
    problems.push(`${plain}/: status ${response.status} with Location ${location}, not a 301 or 308 to ${opt.url}/`);
  }
  notes.push(`${plain}/ ${response.status} to ${location}`);
}

// The files kept from the old site.
for (const { file, bytes, sha256: want } of VERBATIM_FILES) {
  const { response, body } = await get(`${opt.url}/${file}`);
  if (response.status !== 200) problems.push(`/${file}: status ${response.status}, not 200`);
  if (body.length !== bytes || sha256(body) !== want) {
    problems.push(`/${file}: ${body.length} bytes with SHA-256 ${sha256(body)}, not the ${bytes} bytes of the gh-pages copy (${want})`);
  }
  notes.push(`/${file} ${response.status}, ${body.length} bytes`);
}

// External badge bytes are not part of dist, and the checks before the
// deploy serve local stand-ins. This is the one check of the real images of
// the strip of the index pages (the workflow badges of next and master, and
// OpenSSF Best Practices): only these URLs, without following a redirect. A
// service outage is retried three times with a growing pause before it
// counts as a problem.
for (const src of EXTERNAL_BADGE_URLS) {
  let last = '';
  for (let attempt = 1; attempt <= 4; attempt++) {
    try {
      const response = await fetch(src, { redirect: 'manual', signal: AbortSignal.timeout(15000) });
      const body = await response.text();
      if (response.status === 200 && response.headers.get('content-type')?.startsWith('image/svg+xml') && body.includes('<svg')) {
        notes.push(`badge ${src}: direct SVG 200 (${body.length} characters) at attempt ${attempt}`);
        last = '';
        break;
      }
      last = `expected a direct SVG 200, got ${response.status} ${response.headers.get('content-type') ?? ''}`.trim();
    } catch (error) { last = error.message; }
    if (attempt < 4) await new Promise(resolve => setTimeout(resolve, 5000 * attempt));
  }
  if (last) problems.push(`badge ${src}: ${last} after 4 attempts`);
}

// The environment and the deployments, read back with gh api.
if (opt.gh) {
  const api = (route) => JSON.parse(execFileSync('gh', ['api', route], { encoding: 'utf8' }));
  const environment = api(`repos/${REPO}/environments/github-pages`);
  const policy = environment.deployment_branch_policy;
  if (!policy || policy.custom_branch_policies !== true || policy.protected_branches !== false) {
    problems.push(`environment github-pages: deployment_branch_policy is ${JSON.stringify(policy)}, not custom branch policies`);
  } else {
    const { branch_policies: list } = api(`repos/${REPO}/environments/github-pages/deployment-branch-policies`);
    const names = list.map((p) => `${p.type ?? 'branch'}:${p.name}`);
    if (names.length !== 1 || names[0] !== `branch:${BRANCH}`) {
      problems.push(`environment github-pages: the deployment branch policies are ${JSON.stringify(names)}, not only branch:${BRANCH}`);
    }
    notes.push(`environment github-pages: ${names.join(', ')}`);
  }
  const deployments = api(`repos/${REPO}/deployments?environment=github-pages&per_page=1`);
  if (deployments.length === 0) problems.push('environment github-pages: no deployment');
  else {
    const [latest] = deployments;
    if (latest.ref !== BRANCH) problems.push(`the latest deployment (${latest.id}, ${latest.created_at}) came from ${latest.ref}, not ${BRANCH}`);
    notes.push(`latest deployment ${latest.id} from ${latest.ref} at ${latest.sha} (${latest.created_at})`);
  }
}

// Lighthouse on the live home page.
if (opt.lighthouse) {
  const { default: lighthouse } = await import('lighthouse');
  const { chromium } = await import('playwright');
  const port = 9800 + Math.floor(Math.random() * 100);
  const browser = await chromium.launch({ args: [`--remote-debugging-port=${port}`] });
  try {
    const { lhr } = await lighthouse(`${opt.url}/`, { port, output: 'json', logLevel: 'error' });
    if (lhr.runtimeError) problems.push(`Lighthouse could not run: ${lhr.runtimeError.message}`);
    else {
      const scores = Object.values(lhr.categories).map((c) => `${c.title} ${Math.round(c.score * 100)}`);
      notes.push(`Lighthouse on ${opt.url}/: ${scores.join(', ')}`);
      for (const ref of lhr.categories.accessibility.auditRefs) {
        const audit = lhr.audits[ref.id];
        if (audit.score !== null && audit.score < 1) problems.push(`Lighthouse accessibility: ${audit.id} (${audit.title}), score ${audit.score}`);
      }
    }
  } finally {
    await browser.close();
  }
}

for (const note of notes) console.log(note);
finish('check-live', problems, `${opt.url}: ${notes.length} results above`);

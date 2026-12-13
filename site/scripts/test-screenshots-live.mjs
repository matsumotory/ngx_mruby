// Checks the retries of screenshots-live.mjs after a 5xx of the site and
// after HTML that differs from the artifact. A proxy in front of the built
// site (lib/serve.mjs) answers the first file with a given suffix that a
// browser asks for (.css or .js) with a given status, the first N times.
// Both are requested on the first page in either language. Another kind of
// rule answers a page (/) with the artifact's HTML changed in one byte, the
// first N times that a navigation of one engine asks for it: a request
// whose Accept header asks for text/html, which a navigation sends and a
// fetch from Node does not, and whose User-Agent is that engine's. So a
// navigation gets other HTML while a fetch from Node gets the artifact, as
// Chromium and check-live.mjs did in run 49102662142 of site.yml
// (screenshots-live.mjs has the details). screenshots-live.mjs runs
// against the proxy as against the published site (--origin). Needs dist/
// with dist/v2/, as screenshots-live.mjs does.
//   a 503 once: the context is checked again, exit 0, the retry recorded
//   a 503 that stays: exit 1 at the limit of the wait, nothing checked again
//   a 404 once: exit 1 at once, no wait
//   a 503 and a 404 in the same context: exit 1 at once, no wait
// and, for each engine of lib/patterns.mjs, with other HTML for the
// navigations of that engine only:
//   HTML that differs for 3 navigations: the browser reads the page again
//     until it is the artifact, the context is checked again, exit 0
//   HTML that differs for every navigation: exit 1 at the limit of the
//     wait, nothing checked again
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { serve } from './lib/serve.mjs';
import { PATTERNS } from './lib/patterns.mjs';

const site = path.resolve(new URL('..', import.meta.url).pathname);
const dist = path.join(site, 'dist');
const backend = await serve(dist);

// rules: [{ suffix, status, times }] or [{ suffix, stale: true, engine,
// times }]. Each rule takes the first path with its suffix that it sees; a
// stale rule counts only the requests of a navigation of its engine.
// Chromium's User-Agent names Chrome, WebKit's does not.
const ENGINE_AGENT = { chromium: agent => /Chrome\//.test(agent), webkit: agent => !/Chrome\//.test(agent) };
const home = fs.readFileSync(path.join(dist, 'index.html'));
const stale = Buffer.from(home.toString('latin1').replace(/data-stars-date="[^"]*"|<\/title>/, m => m.startsWith('data') ? 'data-stars-date="2000-01-01"' : ' </title>'), 'latin1');
assert.ok(!stale.equals(home), 'the stand-in of an earlier build differs from the artifact');
async function faultyProxy(rules) {
  const state = rules.map(rule => ({ ...rule, target: null, injected: 0, seen: 0, other: 0 }));
  const server = http.createServer((request, response) => {
    for (const rule of state) {
      if (rule.target === null && request.url.endsWith(rule.suffix)) rule.target = request.url;
      if (request.url !== rule.target) continue;
      if (rule.stale && !(/text\/html/.test(request.headers.accept ?? '') && ENGINE_AGENT[rule.engine](request.headers['user-agent'] ?? ''))) { rule.other++; continue; }
      rule.seen++;
      if (rule.injected < rule.times) {
        rule.injected++;
        if (rule.stale) response.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end(stale);
        else response.writeHead(rule.status, { 'content-type': 'text/plain' }).end('injected');
        return;
      }
    }
    const upstream = http.request(backend.url + request.url, { method: request.method, headers: request.headers }, answer => {
      response.writeHead(answer.statusCode, answer.headers);
      answer.pipe(response);
    });
    upstream.on('error', error => { response.destroy(error); });
    request.pipe(upstream);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  return {
    url: `http://127.0.0.1:${server.address().port}`,
    state: () => state,
    close: () => new Promise(resolve => { server.closeAllConnections(); server.close(resolve); }),
  };
}

async function run(name, rules, waitLimit) {
  const proxy = await faultyProxy(rules);
  const out = path.join(site, 'build-screenshots', 'test-screenshots-live', name);
  fs.rmSync(out, { recursive: true, force: true });
  const started = Date.now();
  // Asynchronous: the proxy runs in this process while the child runs.
  const child = await new Promise(resolve => {
    const p = spawn(process.execPath, [path.join(site, 'scripts/screenshots-live.mjs'), '--origin', proxy.url, '--wait-limit', String(waitLimit), '--out', out], { cwd: site });
    let stdout = '', stderr = '';
    p.stdout.on('data', d => { stdout += d; });
    p.stderr.on('data', d => { stderr += d; });
    p.on('close', code => resolve({ code, stdout, stderr }));
  });
  const seconds = (Date.now() - started) / 1000;
  const state = proxy.state();
  await proxy.close();
  const evidence = JSON.parse(fs.readFileSync(path.join(out, 'evidence.json'), 'utf8'));
  const injected = state.map(rule => `${rule.target} answered ${rule.stale ? `other HTML to ${rule.engine}` : rule.status} ${rule.injected} time(s) of ${rule.seen}`).join(', ');
  console.log(`test-screenshots-live: ${name}: exit ${child.code} in ${seconds.toFixed(1)} s; ${injected}; retries ${JSON.stringify(evidence.retries.map(({ first_failure, ...retry }) => retry))}`);
  return { ...child, state, evidence, out };
}

try {
  const once = await run('503-once', [{ suffix: '.css', status: 503, times: 1 }], 30);
  assert.equal(once.code, 0, once.stderr);
  assert.equal(once.evidence.complete, true);
  assert.equal(once.evidence.pages.length, 16);
  for (const page of once.evidence.pages.filter(({ route }) => route === '/' || route === '/ja/')) {
    assert.ok(fs.existsSync(path.join(once.out, `${page.files}-quickstart.png`)), `${page.route}: the short quick start was captured`);
  }
  const guides = once.evidence.pages.filter(({ route }) => route.endsWith('/guides/proxy-examples/'));
  assert.equal(guides.length, 4, 'both guide languages are visited in both engines');
  for (const page of guides) assert.ok(fs.existsSync(path.join(once.out, `${page.files}-example.png`)), `${page.route}: the relocated example was captured`);
  assert.equal(once.evidence.retries.length, 1);
  assert.equal(once.evidence.retries[0].status, 503);
  assert.equal(once.evidence.retries[0].recovered, true);
  assert.ok(once.evidence.retries[0].url.endsWith(once.state[0].target));
  assert.ok(once.evidence.retries[0].first_failure.some(line => line.startsWith('HTTP 503 ')));
  assert.match(once.stdout, /answered 503; it answered 200 after [\d.]+ s/);
  assert.match(once.stdout, /1 context\(s\) checked again after a 5xx or HTML/);

  const stays = await run('503-stays', [{ suffix: '.css', status: 503, times: Infinity }], 3);
  assert.equal(stays.code, 1);
  assert.equal(stays.evidence.complete, false);
  assert.equal(stays.evidence.retries.length, 1);
  assert.equal(stays.evidence.retries[0].recovered, false);
  assert.equal(stays.evidence.retries[0].last, 503);
  assert.equal(stays.state[0].seen, 1 + stays.evidence.retries[0].polls, 'the context is not checked again when the URL stays 503');
  assert.match(stays.stdout, /still answered 503 after [\d.]+ s/);
  assert.match(stays.stderr, /HTTP 503/);

  const missing = await run('404-once', [{ suffix: '.css', status: 404, times: 1 }], 30);
  assert.equal(missing.code, 1);
  assert.equal(missing.evidence.complete, false);
  assert.deepEqual(missing.evidence.retries, []);
  assert.equal(missing.state[0].seen, 1, 'a 404 is not fetched again');
  assert.match(missing.stderr, /HTTP 404/);

  const mixed = await run('503-and-404', [{ suffix: '.css', status: 503, times: 1 }, { suffix: '.js', status: 404, times: 1 }], 30);
  assert.equal(mixed.code, 1);
  assert.equal(mixed.evidence.complete, false);
  assert.deepEqual(mixed.evidence.retries, []);
  assert.equal(mixed.state[0].seen, 1, 'the 503 of a context that also had a 404 is not fetched again');
  assert.equal(mixed.state[1].injected, 1);
  assert.match(mixed.stderr, /HTTP 404/);

  // Each engine in turn: only the navigations of that engine get other
  // HTML, so the context that fails is that engine's in English, the one
  // context of the engine that opens /, whether its pattern runs first or
  // after the other.
  for (const { engine, width } of PATTERNS) {
    // Three navigations to / get other HTML: the visit, then two polls; the
    // third poll gets the artifact. A wait that fetched from Node would see
    // the artifact at once and fail again on the second visit.
    const html = await run(`html-3-${engine}`, [{ suffix: '/', stale: true, engine, times: 3 }], 60);
    assert.equal(html.code, 0, html.stderr);
    assert.equal(html.evidence.complete, true);
    assert.equal(html.evidence.pages.length, 16);
    assert.equal(html.evidence.retries.length, 1);
    const [htmlRetry] = html.evidence.retries;
    assert.equal(htmlRetry.kind, 'html');
    assert.equal(htmlRetry.context, `${engine}-en-${width}`);
    assert.equal(html.state[0].target, '/');
    assert.equal(new URL(htmlRetry.url).pathname, '/');
    assert.equal(htmlRetry.recovered, true);
    assert.equal(htmlRetry.polls, 3);
    assert.ok(htmlRetry.first_failure.some(line => line.includes('/: live HTML differs from the verified artifact')));
    assert.equal(html.state[0].injected, 3);
    assert.equal(html.state[0].seen, 1 + htmlRetry.polls + 1, `the visit of ${engine}, its polls, and its visit again`);
    assert.ok(html.state[0].other >= 1, 'the other engine opened / as well and got the artifact');
    assert.match(html.stdout, new RegExp(`/ differed from the artifact; ${engine} got the artifact for every page of the context after [\\d.]+ s \\(3 polls\\); checking the context again`));
    assert.match(html.stdout, /1 context\(s\) checked again after a 5xx or HTML that differed from the artifact/);

    const htmlStays = await run(`html-stays-${engine}`, [{ suffix: '/', stale: true, engine, times: Infinity }], 8);
    assert.equal(htmlStays.code, 1);
    assert.equal(htmlStays.evidence.complete, false);
    assert.equal(htmlStays.evidence.retries.length, 1);
    assert.equal(htmlStays.evidence.retries[0].kind, 'html');
    assert.equal(htmlStays.evidence.retries[0].context, `${engine}-en-${width}`);
    assert.equal(htmlStays.evidence.retries[0].recovered, false);
    assert.match(htmlStays.evidence.retries[0].last, /^\/: 200, \d+ bytes, not the artifact$/);
    assert.ok(htmlStays.evidence.retries[0].polls >= 2);
    assert.equal(htmlStays.state[0].seen, 1 + htmlStays.evidence.retries[0].polls, 'the context is not checked again when the page stays other HTML');
    assert.match(htmlStays.stdout, new RegExp(`at the limit of the wait, ${engine} still got /: 200`));
    assert.match(htmlStays.stderr, /live HTML differs from the verified artifact/);
  }
  console.log(`test-screenshots-live: ok; a 503 that ends and HTML of an earlier build that ends (in ${PATTERNS.map(p => p.engine).join(' and ')}) are checked again; a 503 that stays, HTML that stays, a 404, and a 503 with a 404 fail`);
} finally {
  await backend.close();
}
